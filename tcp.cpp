#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using Session = std::unique_ptr<SSL, decltype(&SSL_free)>;

struct Socket {
    int fd;
    explicit Socket(int value) : fd(value) {
        if (fd < 0) throw std::runtime_error("socket error");
    }
    ~Socket() { close(fd); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

std::string read_line(int fd, SSL* ssl) {
    std::string data;
    char c;
    while (data.size() < 4096) {
        int n = ssl ? SSL_read(ssl, &c, 1) : recv(fd, &c, 1, 0);
        check(n == 1, "read error");
        if (c == '\n') return data;
        data += c;
    }
    throw std::runtime_error("message too long");
}

void write_all(int fd, SSL* ssl, const std::string& data) {
    size_t pos = 0;
    while (pos < data.size()) {
        int n = ssl ? SSL_write(ssl, data.data() + pos, data.size() - pos)
                    : send(fd, data.data() + pos, data.size() - pos, 0);
        check(n > 0, "write error");
        pos += n;
    }
}

Context make_context(bool server, const std::string& ca) {
    Context ctx(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()), SSL_CTX_free);
    check(bool(ctx), "SSL_CTX_new failed");
    check(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) == 1, "TLS version error");
    if (server) {
        check(SSL_CTX_use_certificate_file(ctx.get(), "certs/server.crt", SSL_FILETYPE_PEM) == 1, "certificate error");
        check(SSL_CTX_use_PrivateKey_file(ctx.get(), "certs/server.key", SSL_FILETYPE_PEM) == 1, "key error");
        check(SSL_CTX_check_private_key(ctx.get()) == 1, "key mismatch");
    } else {
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        check(SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr) == 1, "CA error");
    }
    return ctx;
}

int main(int argc, char** argv) {
    try {
        check(argc >= 4, "usage: tcp server|client plain|tls port [hostname] [CA]");
        std::string mode = argv[1], transport = argv[2];
        check(mode == "server" || mode == "client", "invalid mode");
        check(transport == "plain" || transport == "tls", "invalid transport");
        bool server = mode == "server", tls = transport == "tls";
        int port = std::stoi(argv[3]);
        check(port > 0 && port <= 65535, "invalid port");
        std::string host = argc > 4 ? argv[4] : "localhost";
        std::string ca = argc > 5 ? argv[5] : "certs/ca.crt";
        Context ctx(nullptr, SSL_CTX_free);
        if (tls) ctx = make_context(server, ca);
        Socket sock(socket(AF_INET, SOCK_STREAM, 0));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (server) {
            int yes = 1;
            setsockopt(sock.fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            check(bind(sock.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind error");
            check(listen(sock.fd, 5) == 0, "listen error");
            std::cout << "Listening on " << port << std::endl;
        } else {
            check(connect(sock.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "connect error");
        }
        Socket peer(server ? accept(sock.fd, nullptr, nullptr) : dup(sock.fd));
        Session ssl(nullptr, SSL_free);
        if (tls) {
            ssl.reset(SSL_new(ctx.get()));
            check(bool(ssl), "SSL_new failed");
            check(SSL_set_fd(ssl.get(), peer.fd) == 1, "SSL_set_fd failed");
            if (!server) {
                check(SSL_set_tlsext_host_name(ssl.get(), host.c_str()) == 1, "SNI error");
                check(SSL_set1_host(ssl.get(), host.c_str()) == 1, "hostname error");
            }
            check((server ? SSL_accept(ssl.get()) : SSL_connect(ssl.get())) == 1, "handshake failed");
            std::cout << SSL_get_version(ssl.get()) << " " << SSL_get_cipher(ssl.get()) << std::endl;
            if (!server) {
                check(SSL_get_verify_result(ssl.get()) == X509_V_OK, "certificate verification failed");
                std::cout << "Certificate: OK" << std::endl;
            }
        }
        if (server) {
            std::cout << "Received: " << read_line(peer.fd, ssl.get()) << std::endl;
            write_all(peer.fd, ssl.get(), "Hello from server\n");
        } else {
            write_all(peer.fd, ssl.get(), "Hello from client\n");
            std::cout << "Received: " << read_line(peer.fd, ssl.get()) << std::endl;
        }
        if (ssl && SSL_shutdown(ssl.get()) == 0) SSL_shutdown(ssl.get());
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        ERR_print_errors_fp(stderr);
        return 1;
    }
}
