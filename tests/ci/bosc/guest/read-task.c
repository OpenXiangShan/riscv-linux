#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static bool is_any_end_marker_line(const char *buf, size_t len) {
    if (len < 6) {
        return false;
    }
    if (buf[0] != '[' || buf[len - 1] != ']') {
        return false;
    }
    if (len < 5 || strcmp(buf + len - 5, "_end]") != 0) {
        return false;
    }
    for (size_t i = 1; i + 5 < len; ++i) {
        if (buf[i] == '[' || buf[i] == ']') {
            return false;
        }
    }
    return true;
}

static bool is_requested_end_marker_line(const char *buf, size_t len, const char *end_marker) {
    size_t marker_len;

    if (end_marker == NULL || end_marker[0] == '\0') {
        return false;
    }

    marker_len = strlen(end_marker);
    if (len != marker_len + 2) {
        return false;
    }
    return buf[0] == '[' && buf[len - 1] == ']' && memcmp(buf + 1, end_marker, marker_len) == 0;
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) {
        return 2;
    }

    const char *path = argv[1];
    const char *end_marker = argc == 5 ? argv[4] : NULL;
    errno = 0;
    unsigned long long addr = strtoull(argv[2], NULL, 0);
    if (errno != 0) {
        return 2;
    }
    errno = 0;
    unsigned long long max_len = strtoull(argv[3], NULL, 0);
    if (errno != 0 || max_len == 0) {
        return 2;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return 1;
    }

    char *buf = malloc((size_t)max_len);
    if (buf == NULL) {
        close(fd);
        return 1;
    }

    ssize_t nread = pread(fd, buf, (size_t)max_len, (off_t)addr);
    close(fd);
    if (nread <= 0) {
        free(buf);
        return 1;
    }

    char *line = malloc((size_t)nread + 1);
    if (line == NULL) {
        free(buf);
        return 1;
    }
    size_t line_len = 0;

    for (ssize_t i = 0; i < nread; ++i) {
        unsigned char ch = (unsigned char)buf[i];
        if (ch == '\0') {
            break;
        }
        if (write(STDOUT_FILENO, &ch, 1) != 1) {
            free(line);
            free(buf);
            return 1;
        }
        if (ch == '\n') {
            if (line_len > 0 && is_requested_end_marker_line(line, line_len, end_marker)) {
                break;
            }
            if (end_marker == NULL && line_len > 0 && is_any_end_marker_line(line, line_len)) {
                break;
            }
            line_len = 0;
            continue;
        }
        if (ch != '\r') {
            line[line_len++] = (char)ch;
            line[line_len] = '\0';
        }
    }

    free(line);
    free(buf);
    return 0;
}
