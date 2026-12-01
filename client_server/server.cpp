#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <bcrypt.h>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fmt/format.h>
#include <list>
#include <mutex>
#include <sqlite3.h>
#include <string>
#include <thread>
#include <utility>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "sqlite3.lib")

#define PORT 8081
#define BUFFER_SIZE 4096

using Salt = std::array<unsigned char, 16>;
using Hash = std::array<unsigned char, 32>;

enum class LoginResult {
    Accepted,
    Registered,
    WrongPassword,
    Error
};

std::mutex coutMutex;
std::mutex clientsMutex;
std::mutex databaseMutex;
std::list<SOCKET> clients;
std::list<SOCKET> allClients;
std::atomic<int> activeThreads{0};
sqlite3 *database = nullptr;
std::atomic<bool> stopServer{false};

template <typename... Args> void Print(FILE *stream, fmt::format_string<Args...> format, Args &&...args) {
    std::lock_guard<std::mutex> lock(coutMutex);
    fmt::print(stream, format, std::forward<Args>(args)...);
    std::fflush(stream);
}

BOOL WINAPI StopServer(DWORD event) {
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) {
        stopServer = true;
        return TRUE;
    }
    return FALSE;
}

bool HashPassword(const std::string &password, const Salt &salt, Hash &hash) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    NTSTATUS result = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (result != 0) {
        Print(stderr, "BCryptOpenAlgorithmProvider failed: 0x{:08X}\n", static_cast<unsigned long>(result));
        return false;
    }
    result = BCryptDeriveKeyPBKDF2(algorithm, reinterpret_cast<PUCHAR>(const_cast<char *>(password.data())), static_cast<ULONG>(password.size()), const_cast<PUCHAR>(salt.data()),
                                   static_cast<ULONG>(salt.size()), 100000, hash.data(), static_cast<ULONG>(hash.size()), 0);
    const NTSTATUS closeResult = BCryptCloseAlgorithmProvider(algorithm, 0);
    if (result != 0) Print(stderr, "Password hash failed: 0x{:08X}\n", static_cast<unsigned long>(result));
    if (closeResult != 0) Print(stderr, "BCryptCloseAlgorithmProvider failed: 0x{:08X}\n", static_cast<unsigned long>(closeResult));
    return result == 0 && closeResult == 0;
}

bool InitDatabase(bool persistent) {
    const char *databaseName = persistent ? "users.db" : ":memory:";
    if (sqlite3_open(databaseName, &database) != SQLITE_OK) {
        Print(stderr, "SQLite open failed: {}\n", database != nullptr ? sqlite3_errmsg(database) : "unknown error");
        return false;
    }
    char *error = nullptr;
    if (sqlite3_exec(database, "CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt BLOB NOT NULL, hash BLOB NOT NULL)", nullptr, nullptr, &error) != SQLITE_OK) {
        Print(stderr, "SQLite init failed: {}\n", error != nullptr ? error : sqlite3_errmsg(database));
        sqlite3_free(error);
        return false;
    }
    sqlite3_busy_timeout(database, 5000);
    return true;
}

LoginResult Authenticate(const std::string &username, const std::string &password) {
    std::lock_guard<std::mutex> lock(databaseMutex);
    sqlite3_stmt *query = nullptr;
    int result = sqlite3_prepare_v2(database, "SELECT salt, hash FROM users WHERE username = ?1", -1, &query, nullptr);
    if (result == SQLITE_OK) result = sqlite3_bind_text(query, 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    if (result == SQLITE_OK) result = sqlite3_step(query);

    if (result == SQLITE_ROW) {
        Salt salt{};
        Hash savedHash{};
        if (sqlite3_column_bytes(query, 0) != static_cast<int>(salt.size()) || sqlite3_column_bytes(query, 1) != static_cast<int>(savedHash.size())) {
            sqlite3_finalize(query);
            Print(stderr, "Некорректная запись пользователя в SQLite.\n");
            return LoginResult::Error;
        }
        std::memcpy(salt.data(), sqlite3_column_blob(query, 0), salt.size());
        std::memcpy(savedHash.data(), sqlite3_column_blob(query, 1), savedHash.size());
        sqlite3_finalize(query);

        Hash enteredHash{};
        if (!HashPassword(password, salt, enteredHash)) return LoginResult::Error;
        unsigned char difference = 0;
        for (std::size_t i = 0; i < savedHash.size(); ++i) difference |= savedHash[i] ^ enteredHash[i];
        return difference == 0 ? LoginResult::Accepted : LoginResult::WrongPassword;
    }

    if (query != nullptr) sqlite3_finalize(query);
    if (result != SQLITE_DONE) {
        Print(stderr, "SQLite lookup failed: {}\n", sqlite3_errmsg(database));
        return LoginResult::Error;
    }

    Salt salt{};
    Hash hash{};
    const NTSTATUS randomResult = BCryptGenRandom(nullptr, salt.data(), static_cast<ULONG>(salt.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (randomResult != 0) {
        Print(stderr, "BCryptGenRandom failed: 0x{:08X}\n", static_cast<unsigned long>(randomResult));
        return LoginResult::Error;
    }
    if (!HashPassword(password, salt, hash)) return LoginResult::Error;

    result = sqlite3_prepare_v2(database, "INSERT INTO users VALUES (?1, ?2, ?3)", -1, &query, nullptr);
    if (result == SQLITE_OK) result = sqlite3_bind_text(query, 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    if (result == SQLITE_OK) result = sqlite3_bind_blob(query, 2, salt.data(), static_cast<int>(salt.size()), SQLITE_TRANSIENT);
    if (result == SQLITE_OK) result = sqlite3_bind_blob(query, 3, hash.data(), static_cast<int>(hash.size()), SQLITE_TRANSIENT);
    if (result == SQLITE_OK) result = sqlite3_step(query);
    if (query != nullptr) sqlite3_finalize(query);
    if (result != SQLITE_DONE) {
        Print(stderr, "SQLite register failed: {}\n", sqlite3_errmsg(database));
        return LoginResult::Error;
    }
    return LoginResult::Registered;
}

bool ReceiveLine(SOCKET socket, std::string &pending, std::string &line, int &error) {
    error = 0;
    while (true) {
        const std::size_t newline = pending.find('\n');
        if (newline != std::string::npos) {
            line = pending.substr(0, newline);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            pending.erase(0, newline + 1);
            return true;
        }
        char buffer[BUFFER_SIZE];
        const int received = recv(socket, buffer, sizeof(buffer), 0);
        if (received == SOCKET_ERROR) {
            error = WSAGetLastError();
            return false;
        }
        if (received == 0) {
            if (pending.empty()) return false;
            line = pending;
            pending.clear();
            return true;
        }
        pending.append(buffer, static_cast<std::size_t>(received));
    }
}

bool SendText(SOCKET socket, const std::string &text) {
    std::size_t sent = 0;
    while (sent < text.size()) {
        const int count = send(socket, text.c_str() + sent, static_cast<int>(text.size() - sent), 0);
        if (count <= 0) return false;
        sent += static_cast<std::size_t>(count);
    }
    return true;
}

bool ParsePort(const char *text, unsigned short &port) {
    unsigned int value = 0;
    for (; *text != '\0'; ++text) {
        if (*text < '0' || *text > '9') return false;
        value = value * 10 + static_cast<unsigned int>(*text - '0');
        if (value > 65535) return false;
    }
    if (value == 0) return false;
    port = static_cast<unsigned short>(value);
    return true;
}

bool IsDisconnectError(int error) { return error == WSAECONNRESET || error == WSAECONNABORTED || error == WSAENOTCONN || error == WSAESHUTDOWN; }

void RemoveClient(SOCKET socket) {
    int closeError = 0;
    {
        std::lock_guard<std::mutex> lock(clientsMutex);
        clients.remove(socket);
        allClients.remove(socket);
        if (closesocket(socket) == SOCKET_ERROR) closeError = WSAGetLastError();
    }
    if (closeError != 0) Print(stderr, "closesocket failed: {}\n", closeError);
}

void HandleThread(SOCKET socket) {
    std::string pending, username, password;
    int error = 0;
    if (!ReceiveLine(socket, pending, username, error) || username.empty()) {
        if (error != 0 && !IsDisconnectError(error)) Print(stderr, "recv failed: {}\n", error);
        RemoveClient(socket);
        return;
    }
    if (!SendText(socket, "PASSWORD\n")) {
        RemoveClient(socket);
        return;
    }

    bool authorized = false;
    while (ReceiveLine(socket, pending, password, error)) {
        if (password.empty()) {
            if (!SendText(socket, "WRONG_PASSWORD\n")) break;
            continue;
        }
        const LoginResult result = Authenticate(username, password);
        if (result == LoginResult::Accepted || result == LoginResult::Registered) {
            const char *response = result == LoginResult::Registered ? "REGISTERED\n" : "LOGIN_OK\n";
            if (!SendText(socket, response)) break;
            authorized = true;
            break;
        }
        if (result == LoginResult::Error) {
            SendText(socket, "AUTH_ERROR\n");
            break;
        }
        if (!SendText(socket, "WRONG_PASSWORD\n")) break;
    }
    if (!authorized) {
        if (error != 0 && !IsDisconnectError(error)) Print(stderr, "recv failed: {}\n", error);
        RemoveClient(socket);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(clientsMutex);
        clients.push_back(socket);
    }

    std::string message;
    while (ReceiveLine(socket, pending, message, error)) {
        Print(stdout, "[{}]: {}\n", username, message);
        const std::string response = fmt::format("[{}]: {}\n", username, message);
        std::lock_guard<std::mutex> lock(clientsMutex);
        for (SOCKET client : clients) {
            if (client == socket) continue;
            if (!SendText(client, response)) {
                const int sendError = WSAGetLastError();
                if (!IsDisconnectError(sendError)) Print(stderr, "send failed: {}\n", sendError);
            }
        }
    }
    if (error != 0 && !IsDisconnectError(error)) Print(stderr, "recv failed: {}\n", error);
    RemoveClient(socket);
}

void HandleClientThread(SOCKET socket) {
    HandleThread(socket);
    --activeThreads;
}

int main(int argc, char *argv[]) {
    unsigned short port = PORT;
    bool persistentDatabase = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--persistent") == 0) persistentDatabase = true;
        else if (!ParsePort(argv[i], port)) {
            Print(stderr, "Usage: server.exe [port] [--persistent]\n");
            return 2;
        }
    }

    SetConsoleOutputCP(CP_UTF8);
    WSADATA wsaData{};
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        Print(stderr, "WSAStartup failed\n");
        return 1;
    }

    SOCKET serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (serverSocket == INVALID_SOCKET) {
        Print(stderr, "socket failed: {}\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }
    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(port);
    if (bind(serverSocket, reinterpret_cast<sockaddr *>(&serverAddr), sizeof(serverAddr)) == SOCKET_ERROR || listen(serverSocket, SOMAXCONN) == SOCKET_ERROR) {
        Print(stderr, "Server setup failed: {}\n", WSAGetLastError());
        closesocket(serverSocket);
        WSACleanup();
        return 1;
    }
    if (!InitDatabase(persistentDatabase)) {
        closesocket(serverSocket);
        if (database != nullptr) sqlite3_close(database);
        WSACleanup();
        return 1;
    }

    SetConsoleCtrlHandler(StopServer, TRUE);
    Print(stdout, "Сервер открыт по порту: {}\n", port);
    while (!stopServer) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(serverSocket, &readSet);
        timeval timeout{1, 0};
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready == SOCKET_ERROR) {
            if (!stopServer) Print(stderr, "select failed: {}\n", WSAGetLastError());
            break;
        }
        if (ready == 0) continue;

        SOCKET clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket == INVALID_SOCKET) {
            if (!stopServer) Print(stderr, "accept failed: {}\n", WSAGetLastError());
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(clientsMutex);
            allClients.push_back(clientSocket);
        }
        ++activeThreads;
        std::thread(HandleClientThread, clientSocket).detach();
    }

    SetConsoleCtrlHandler(StopServer, FALSE);
    closesocket(serverSocket);
    {
        std::lock_guard<std::mutex> lock(clientsMutex);
        for (SOCKET client : allClients) {
            if (shutdown(client, SD_BOTH) == SOCKET_ERROR) Print(stderr, "shutdown failed: {}\n", WSAGetLastError());
        }
    }
    while (activeThreads > 0) Sleep(100);

    const int closeResult = sqlite3_close(database);
    if (closeResult != SQLITE_OK) {
        Print(stderr, "SQLite close failed: {}\n", sqlite3_errstr(closeResult));
    } else {
        database = nullptr;
    }
    WSACleanup();
    Print(stdout, "Сервер закрыт.\n");
    return 0;
}
