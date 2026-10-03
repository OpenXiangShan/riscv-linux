// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/if_alg.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

int main(void)
{
    struct sockaddr_alg sa = { .salg_family = AF_ALG };
    const unsigned char sha[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    const unsigned char aes[16] = {
        0x66,0xe9,0x4b,0xd4,0xef,0x8a,0x2c,0x3b,0x88,0x4c,0xfa,0x59,0xca,0x34,0x2b,0x2e
    };
    unsigned char out[32], zero[16] = {0};
    int fd = socket(AF_ALG, SOCK_SEQPACKET, 0), op;
    CHECK(fd >= 0);
    strcpy((char *)sa.salg_type, "hash");
    strcpy((char *)sa.salg_name, "sha256");
    CHECK(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK((op = accept(fd, NULL, NULL)) >= 0);
    CHECK(write(op, "abc", 3) == 3);
    CHECK(read(op, out, 32) == 32 && memcmp(out, sha, 32) == 0);
    close(op); close(fd);
    CHECK((fd = socket(AF_ALG, SOCK_SEQPACKET, 0)) >= 0);
    strcpy((char *)sa.salg_type, "skcipher");
    strcpy((char *)sa.salg_name, "cbc(aes)");
    CHECK(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(setsockopt(fd, SOL_ALG, ALG_SET_KEY, zero, 16) == 0);
    CHECK((op = accept(fd, NULL, NULL)) >= 0);
    char control[CMSG_SPACE(sizeof(unsigned int)) + CMSG_SPACE(sizeof(struct af_alg_iv) + 16)] = {0};
    struct iovec iov = { .iov_base = zero, .iov_len = 16 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = control, .msg_controllen = sizeof(control) };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_ALG; cmsg->cmsg_type = ALG_SET_OP;
    cmsg->cmsg_len = CMSG_LEN(sizeof(unsigned int));
    *(unsigned int *)CMSG_DATA(cmsg) = ALG_OP_ENCRYPT;
    cmsg = CMSG_NXTHDR(&msg, cmsg);
    cmsg->cmsg_level = SOL_ALG; cmsg->cmsg_type = ALG_SET_IV;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct af_alg_iv) + 16);
    ((struct af_alg_iv *)CMSG_DATA(cmsg))->ivlen = 16;
    CHECK(sendmsg(op, &msg, 0) == 16);
    CHECK(read(op, out, 16) == 16 && memcmp(out, aes, 16) == 0);
    close(op); close(fd);
    puts("SHA256(abc) and AES-128-CBC zero-block known answers passed");
    return 0;
}
