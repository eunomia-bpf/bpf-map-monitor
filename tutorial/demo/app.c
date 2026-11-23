// SPDX-License-Identifier: MIT
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

static unsigned int map_id(int fd)
{
    struct bpf_map_info info = {};
    __u32 length = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &length))
        fail("read map ID");
    return info.id;
}

static void set_value(int fd, __u8 value)
{
    __u32 key = 0;
    if (bpf_map_update_elem(fd, &key, &value, BPF_ANY))
        fail("update lesson_values");
}

/* Send one datagram through the filter to exercise the BPF map lookup. */
static int attach_and_send(int prog_fd)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof(addr);
    struct timeval timeout = { .tv_sec = 2 };
    char byte;
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, length) ||
        getsockname(fd, (struct sockaddr *)&addr, &length))
        fail("bind the lesson socket");
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)))
        fail("attach lesson_filter");
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        sendto(fd, "x", 1, 0, (struct sockaddr *)&addr, length) != 1 ||
        recv(fd, &byte, 1, 0) != 1)
        fail("exercise the lesson socket");
    return fd;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return EXIT_FAILURE;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj) || bpf_object__load(obj))
        fail("load the lesson BPF object");
    int fd = bpf_object__find_map_fd_by_name(obj, "lesson_values");
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "lesson_filter");
    if (fd < 0 || !prog) {
        fputs("Missing lesson_values or lesson_filter in the BPF object.\n", stderr);
        return EXIT_FAILURE;
    }
    set_value(fd, 10);
    int sock = attach_and_send(bpf_program__fd(prog));
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("Loaded lesson_filter on a loopback UDP socket. lesson_values key=0 value=10\n");
    printf("MAP_ID=%u\nDEMO_PID=%ld\n", map_id(fd), (long)getpid());
    puts("Commands: set VALUE (0-255), temporary, quit");

    char *command = NULL;
    size_t capacity = 0;
    ssize_t length;
    while ((length = getline(&command, &capacity, stdin)) >= 0) {
        if (length && command[length - 1] == '\n')
            command[--length] = '\0';
        if (length && command[length - 1] == '\r')
            command[--length] = '\0';
        if ((size_t)length != strlen(command)) {
            fputs("Expected a text command.\n", stderr);
            continue;
        }
        if (strcmp(command, "quit") == 0)
            break;
        if (strcmp(command, "temporary") == 0) {
            union bpf_attr spec = { .map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4,
                                    .max_entries = 1, .map_name = "lesson_tmp" };
            int tmp = syscall(__NR_bpf, BPF_MAP_CREATE, &spec, sizeof(spec));
            if (tmp < 0)
                fail("create lesson_tmp");
            unsigned int id = map_id(tmp);
            close(tmp);
            printf("lesson_tmp ID=%u\n", id);
        } else if (strncmp(command, "set ", 4) == 0) {
            const char *digits = command + 4;
            char *end;
            long value = strtol(digits, &end, 10);
            if (*digits < '0' || *digits > '9' || *end || value > 255) {
                fputs("Enter a decimal byte from 0 to 255 (for example, set 20).\n", stderr);
                continue;
            }
            set_value(fd, (__u8)value);
            printf("lesson_values key=0 value=%ld\n", value);
        } else {
            fputs("Commands: set VALUE (0-255), temporary, quit\n", stderr);
        }
    }
    free(command);
    close(sock);
    bpf_object__close(obj);
    return ferror(stdin) ? EXIT_FAILURE : EXIT_SUCCESS;
}
