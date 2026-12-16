// SPDX-License-Identifier: GPL-2.0
// Guest half of the fork benchmark (crates/bedrock-lab/examples/fork_bench.rs),
// run as /init by nix/fork-bench-initrd.nix.
//
// Maps a working set of FORK_BENCH_PAGES pages (a kernel command-line
// variable, which the kernel hands to init as environment) and writes every
// page, so the checkpoint already holds them. Each testcase is a u64 seed and
// a u32 page count: it increments one byte in that many pseudo-random
// working-set pages and adds each byte's old value plus one to a byte of a
// 64KB feedback map, so a working-set page left dirty by an earlier testcase
// changes the map. Testcases with the same seed write the same pages, so the
// host chooses how much successive testcases overlap.

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "libvmcall.h"

#define PAGE_SIZE 4096UL
#define DEFAULT_PAGES 16384UL
#define MAP_SIZE (64UL * 1024)

static void die(const char *what)
{
	fprintf(stderr, "fork-bench: %s failed\n", what);
	vmcall_shutdown();
	for (;;)
		pause();
}

// The initramfs has no /dev/console, so the kernel gave init no stdio.
static void open_console(void)
{
	mkdir("/dev", 0755);
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0)
		return;
	int fd = open("/dev/console", O_RDWR);
	if (fd < 0)
		return;
	for (int i = 0; i < 3; i++)
		dup2(fd, i);
	if (fd > 2)
		close(fd);
}

// Buffers the host reads or writes must be resident at a fixed guest-physical
// address, and the working set must be in the checkpoint rather than faulted
// in by each testcase: write every page, then pin them.
static void *resident(size_t size, const char *what)
{
	void *buf = mmap(NULL, size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED)
		die(what);
	memset(buf, 0, size);
	if (mlock(buf, size) != 0)
		die(what);
	return buf;
}

static uint64_t xorshift64(uint64_t *state)
{
	uint64_t x = *state;

	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	return *state = x;
}

int main(void)
{
	open_console();

	const char *env = getenv("FORK_BENCH_PAGES");
	unsigned long pages = env ? strtoul(env, NULL, 0) : DEFAULT_PAGES;
	if (pages == 0)
		die("parsing FORK_BENCH_PAGES");
	uint8_t *set = resident(pages * PAGE_SIZE, "mapping the working set");

	// Lets bedrock deliver timers and stop at deadlines precisely (see
	// guest/pebs-register.c); PID 1 never exits, so the page stays pinned.
	void *pebs = resident(PAGE_SIZE, "mapping the PEBS page");
	if (vmcall_register_pebs_page(pebs) != VMCALL_OK)
		fprintf(stderr, "fork-bench: no PEBS page, deadlines may overshoot\n");

	uint8_t *map = resident(MAP_SIZE, "mapping the feedback map");
	// On the stack, not .rodata: the hypervisor can't fault in the id's page.
	char map_id[] = "fork-bench-map";
	if (vmcall_register_feedback_buffer(map, MAP_SIZE, map_id,
					    sizeof(map_id) - 1) >=
	    VMCALL_FB_ERR_NO_SLOTS)
		die("registering the feedback map");

	uint64_t *input = resident(VMCALL_FEEDBACK_BUFFER_MAX_SIZE,
				   "mapping the input buffer");
	if (vmcall_register_fuzz_input_buffer(input,
					      VMCALL_FEEDBACK_BUFFER_MAX_SIZE) !=
	    VMCALL_OK)
		die("registering the input buffer");
	const uint8_t *data = (const uint8_t *)input + VMCALL_FUZZ_INPUT_HEADER_LEN;

	printf("fork-bench: %lu working-set pages\n", pages);
	vmcall_ready();

	for (;;) {
		// Reports the previous testcase's status (input[1]) and waits
		// for the next; the host checkpoints at the first call.
		vmcall_fuzz_next_input();
		if (input[0] < 12) {
			input[1] = VMCALL_FUZZ_STATUS_SKIP;
			continue;
		}
		uint64_t seed;
		uint32_t count;
		memcpy(&seed, data, sizeof(seed));
		memcpy(&count, data + sizeof(seed), sizeof(count));

		uint64_t state = seed | 1;
		for (uint32_t i = 0; i < count; i++) {
			uint64_t r = xorshift64(&state);
			uint8_t *byte = &set[(r % pages) * PAGE_SIZE + (r >> 52)];
			map[(r >> 20) % MAP_SIZE] += 1 + (*byte)++;
		}
		input[1] = VMCALL_FUZZ_STATUS_OK;
	}
}
