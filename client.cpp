#pragma comment(lib, "ws2_32.lib")

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#define FMT_HEADER_ONLY
#include <cstdio>
#include <fmt/format.h>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#define PORT 8081
#define BUFFER_SIZE 4096
#define SERVER_IP "127.0.0.1"

std::mutex coutMutex;

template <typename... Args> void Print(FILE *stream, fmt::format_string<Args...> format, Args &&...args) {
	std::lock_guard<std::mutex> lock(coutMutex);
	fmt::print(stream, format, std::forward<Args>(args)...);
	std::fflush(stream);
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

bool SendText(SOCKET socket, const std::string &text) {
	std::size_t sent = 0;
	while (sent < text.size()) {
		const int count = send(socket, text.c_str() + sent, static_cast<int>(text.size() - sent), 0);
		if (count <= 0) {
			Print(stderr, "send failed: {}\n", WSAGetLastError());
			return false;
		}
		sent += static_cast<std::size_t>(count);
	}
	return true;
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

void RecieveLoop(SOCKET socket) {
	std::string pending, message;
	int error = 0;
	while (ReceiveLine(socket, pending, message, error)) Print(stdout, "{}\n", message);
	if (error != 0) Print(stderr, "recv failed: {}\n", error);
	else Print(stdout, "Соединение закрыто на стороне сервера.\n");
}

bool ConnectToServer(SOCKET &socket, unsigned short port) {
	socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (socket == INVALID_SOCKET) {
		Print(stderr, "socket failed: {}\n", WSAGetLastError());
		return false;
	}

	sockaddr_in serverAddr{};
	serverAddr.sin_family = AF_INET;
	serverAddr.sin_port = htons(port);
	if (inet_pton(AF_INET, SERVER_IP, &serverAddr.sin_addr) != 1 || connect(socket, reinterpret_cast<sockaddr *>(&serverAddr), sizeof(serverAddr)) == SOCKET_ERROR) {
		Print(stderr, "connect failed: {}\n", WSAGetLastError());
		closesocket(socket);
		socket = INVALID_SOCKET;
		return false;
	}
	return true;
}

int main(int argc, char *argv[]) {
	unsigned short port = PORT;
	if (argc > 2 || (argc == 2 && !ParsePort(argv[1], port))) {
		Print(stderr, "Usage: client.exe [port]\n");
		return 2;
	}
	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);

	WSADATA wsaData{};
	const int startupResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
	if (startupResult != 0) {
		Print(stderr, "Winsock failed: {}\n", startupResult);
		return 1;
	}
	SOCKET socket = INVALID_SOCKET;
	if (!ConnectToServer(socket, port)) {
		WSACleanup();
		return 1;
	}

	std::string pending, response;
	int error = 0;
	bool authorized = false;
	while (!authorized) {
		std::string username;
		do {
			Print(stdout, "Введите логин: ");
			if (!std::getline(std::cin, username)) {
				closesocket(socket);
				WSACleanup();
				return 1;
			}
		} while (username.empty());
		if (!SendText(socket, username + "\n") || !ReceiveLine(socket, pending, response, error) || response != "PASSWORD") {
			Print(stderr, "Не удалось начать авторизацию. Ошибка: {}\n", error);
			closesocket(socket);
			WSACleanup();
			return 1;
		}

		while (true) {
			std::string password;
			Print(stdout, "Введите пароль (Enter — сменить логин): ");
			if (!std::getline(std::cin, password)) {
				closesocket(socket);
				WSACleanup();
				return 1;
			}
			if (password.empty()) {
				closesocket(socket);
				pending.clear();
				if (!ConnectToServer(socket, port)) {
					WSACleanup();
					return 1;
				}
				Print(stdout, "Введите логин заново.\n");
				break;
			}
			if (!SendText(socket, password + "\n") || !ReceiveLine(socket, pending, response, error)) {
				Print(stderr, "Ошибка соединения с сервером: {}\n", error);
				closesocket(socket);
				WSACleanup();
				return 1;
			}
			if (response == "LOGIN_OK" || response == "REGISTERED") {
				if (response == "REGISTERED") Print(stdout, "Новая учётная запись создана.\n");
				else Print(stdout, "Вход выполнен.\n");
				authorized = true;
				break;
			}
			if (response == "WRONG_PASSWORD") {
				Print(stderr, "Неверный пароль, попробуйте ещё раз.\n");
				continue;
			}
			Print(stderr, "Ошибка авторизации на сервере.\n");
			closesocket(socket);
			WSACleanup();
			return 1;
		}
	}

	Print(stdout, "Введите сообщение (exit для выхода):\n");
	std::thread recieveLoop(RecieveLoop, socket);
	std::string message;
	while (std::getline(std::cin, message) && message != "exit") {
		if (!SendText(socket, message + "\n")) break;
	}
	shutdown(socket, SD_SEND);
	recieveLoop.join();
	closesocket(socket);
	WSACleanup();
	return 0;
}
