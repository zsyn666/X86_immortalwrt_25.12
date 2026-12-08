/* SPDX-License-Identifier: MIT */
#include <crypt.h>
#include <fcntl.h>
#include <shadow.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

int main(void)
{
    static const char alphabet[] =
        "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    unsigned char random_bytes[16];
    char salt[30] = "$2b$12$";
    struct spwd *root;
    char *password, *digest;
    size_t cursor = 7;
    unsigned bits = 0, pending = 0;
    int tty;

    tty = open("/dev/tty", O_RDWR);
    if (geteuid() != 0 || tty < 0) {
        fputs("Run from an interactive root terminal.\n", stderr);
        return 1;
    }
    close(tty);

    root = getspnam("root");
    if (!root || root->sp_pwdp[0] != '$') {
        fputs("Set the OpenWrt root password first.\n", stderr);
        return 1;
    }

    password = getpass("Current OpenWrt root password: ");
    if (!password)
        return 1;
    size_t length = strlen(password);
    digest = length > 0 && length <= 72 ? crypt(password, root->sp_pwdp) : NULL;
    if (!digest || strcmp(digest, root->sp_pwdp) != 0) {
        explicit_bzero(password, length);
        fputs("Root password rejected or exceeds the bcrypt limit of 72 bytes.\n", stderr);
        return 1;
    }

    if (getrandom(random_bytes, sizeof(random_bytes), 0) != sizeof(random_bytes)) {
        explicit_bzero(password, length);
        return 1;
    }
    for (size_t i = 0; i < sizeof(random_bytes); ++i) {
        pending = (pending << 8) | random_bytes[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            salt[cursor++] = alphabet[(pending >> bits) & 63];
        }
    }
    salt[cursor] = alphabet[(pending << (6 - bits)) & 63];
    digest = crypt(password, salt);
    explicit_bzero(password, length);
    if (!digest || strncmp(digest, salt, 29) != 0) {
        fputs("Unable to generate a bcrypt password hash.\n", stderr);
        return 1;
    }
    return puts(digest) < 0;
}
