// SPDX-License-Identifier: Apache-2.0
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/capability.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "snapshot.h"

#ifndef OBJECT_PATH
#define OBJECT_PATH "/usr/libexec/agent-sec/kubernetes-memory-cgroup.bpf.o"
#endif

static int restrict_caps(unsigned int high)
{
    struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct caps[2] = {};
    caps[1].effective = caps[1].permitted = high;
    return syscall(SYS_capset, &header, caps);
}

static int valid_id(const char *id)
{
    return strlen(id) == CGROUP_ID_LEN && strspn(id, "0123456789abcdef") == CGROUP_ID_LEN;
}

int main(int argc, char **argv)
{
    if (argc != 3 || strlen(argv[1]) != 36 || !valid_id(argv[2]))
        return 2;
    struct owner tag = {};
    snprintf(tag.pod, sizeof(tag.pod), "pod%s", argv[1]);
    memcpy(tag.container, argv[2], CGROUP_ID_LEN);
    struct rlimit budget = {RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK, &budget) && errno != EPERM)
        return 3;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) ||
        restrict_caps((1U << (CAP_BPF - 32)) | (1U << (CAP_PERFMON - 32))))
        return 4;
    struct bpf_object *object = bpf_object__open_file(OBJECT_PATH, NULL);
    if (libbpf_get_error(object) || !object || bpf_object__load(object))
        return 5;
    unsigned int one = 1;
    if (bpf_map_update_elem(bpf_object__find_map_fd_by_name(object, "owner"), &tag, &one, BPF_NOEXIST))
        return 6;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    struct observation *out = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED,
        bpf_object__find_map_fd_by_name(object, "observation"), 0);
    if (out == MAP_FAILED)
        return 7;
    struct bpf_link *link = bpf_program__attach_raw_tracepoint(bpf_object__find_program_by_name(object, "snapshot"), "sys_enter");
    if (libbpf_get_error(link) || !link || restrict_caps(0))
        return 8;
    char line[CGROUP_ID_LEN + 2];
    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\n")] = '\0';
        if (!valid_id(line))
            break;
        memset(out, 0, sizeof(*out));
        memcpy(out->target, line, CGROUP_ID_LEN);
        syscall(SYS_getpgid, 0);
        if (out->state == SNAPSHOT_COMPLETE && out->id > 1)
            printf("%llu\n", out->id);
        else if (out->state == SNAPSHOT_COMPLETE)
            puts("target unavailable");
        else if (out->state == SNAPSHOT_TRUNCATED)
            puts("capacity exceeded");
        else
            puts("unsupported layout");
        fflush(stdout);
    }
    bpf_link__destroy(link);
    munmap(out, page);
    bpf_object__close(object);
    return 0;
}
