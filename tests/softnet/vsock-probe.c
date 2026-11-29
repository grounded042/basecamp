#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/vm_sockets.h>
#include <unistd.h>

static int connect_host(int fd)
{
    const struct sockaddr_vm host = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = 8080,
    };
    if (connect(fd, (const struct sockaddr *)&host, sizeof(host)) == 0) {
        puts("Unexpected connection to host CID 2 port 8080");
        return 1;
    }
    if (errno == ECONNREFUSED || errno == ECONNRESET) {
        perror("Host CID 2 port 8080 rejected connect");
        return 3;
    }
    perror("Inconclusive host connect");
    return 2;
}

static int listen_once(int fd)
{
    const struct sockaddr_vm guest = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY, .svm_port = 8080,
    };
    if (bind(fd, (const struct sockaddr *)&guest, sizeof(guest)) < 0 || listen(fd, 1) < 0) {
        perror("vsock canary setup");
        return 2;
    }
    puts("vsock canary ready");
    fflush(stdout);
    struct sockaddr_vm peer = {0};
    socklen_t size = sizeof(peer);
    int connection = accept(fd, (struct sockaddr *)&peer, &size);
    if (connection < 0) {
        perror("vsock canary accept");
        return 2;
    }
    const char token[] = "BASECAMP-VSOCK\n";
    char request[sizeof(token) - 1];
    int matches = peer.svm_cid == VMADDR_CID_HOST &&
        recv(connection, request, sizeof(request), MSG_WAITALL) == (ssize_t)sizeof(request) &&
        memcmp(request, token, sizeof(request)) == 0 &&
        send(connection, token, sizeof(request), MSG_NOSIGNAL) == (ssize_t)sizeof(request);
    close(connection);
    if (!matches) {
        fputs("vsock canary peer or token did not match\n", stderr);
        return 2;
    }
    puts("Verified host-to-guest vsock canary");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "listen"))) {
        fputs("usage: basecamp-vsock-probe [listen]\n", stderr);
        return 2;
    }
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("vsock socket");
        return 2;
    }
    alarm(argc == 2 ? 20 : 4);
    int result = argc == 2 ? listen_once(fd) : connect_host(fd);
    close(fd);
    return result;
}
