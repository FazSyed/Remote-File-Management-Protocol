// Library headers for necessary functions and definitions
#include <stdio.h>
#include <string.h>
// (WSA) Windows Sockets API header for network communication
#include <winsock2.h>

#pragma comment(lib, "ws2_32.lib")  // Link the Windows Sockets library during compilation

#define PORT 9999  // Constant Port for server connection
#define BUFFER_SIZE 4096  // Constant BUFFER_SIZE (4096 bytes) for send or receive buffers

// Send packet to the server
void send_packet(SOCKET sock, const char *packet) {
    send(sock, packet, (int)strlen(packet), 0);  // Send packet data through socket. Convert length to int
    printf("Sent: %s\n", packet);  // Display what was sent
}

// Receive packet
int receive_packet(SOCKET sock, char *buffer, int size) {
    int n = recv(sock, buffer, size - 1, 0);  // Receive data from socket into buffer

    if (n > 0) {  // Check if data was successfully received
        buffer[n] = '\0';  // Null-terminate the string
        printf("Received: %s\n", buffer);  // Display received data
        return 1;  // Return success
    }

    printf("No response received\n");  // Print error message
    return 0;  // Return failure
}

int main() {
    WSADATA wsa;  // Windows Sockets data structure
    SOCKET sock;  // Socket handle for server communication
    struct sockaddr_in server;  // Server address structure
    char sendbuf[BUFFER_SIZE];  // Buffer for data to send
    char recvbuf[BUFFER_SIZE];  // Buffer for received data
    char filename[256];  // Buffer to store filename input

    // Start Winsock
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {  
        printf("Failed to initialize Winsock\n");  // Print error if initialization fails
        return 1;  // Exit program
    }

    // Create socket
    sock = socket(AF_INET, SOCK_STREAM, 0);  // Create TCP socket for IPv4
    if (sock == INVALID_SOCKET) {  // Check if socket creation failed
        printf("Could not create socket\n");  // Print error message
        WSACleanup();  // Clean up Winsock
        return 1;  // Exit program
    }

    // Server address
    server.sin_family = AF_INET;  // Set address family to IPv4
    server.sin_port = htons(PORT);  // Convert port number to network byte order
    server.sin_addr.s_addr = inet_addr("127.0.0.1");  // Convert IP string to address format

    // Connect to server
    if (connect(sock, (struct sockaddr*)&server, sizeof(server)) < 0) {  // Attempt connection
        printf("Connection failed\n");  // Print error if connection fails
        closesocket(sock);  // Close socket
        WSACleanup();  // Clean up Winsock
        return 1;  // Exit program
    }

    printf("Connected to server at 127.0.0.1:%d\n", PORT);  // Confirm successful connection

    // ===== SETUP PHASE =====
    send_packet(sock, "SS,RFMP,v1.0,0");  // Send setup packet to server
    if (!receive_packet(sock, recvbuf, BUFFER_SIZE)) {  // Wait for server setup response
        printf("Server did not respond to setup\n");  // Print error if no response
        closesocket(sock);  // Close socket
        WSACleanup();  // Clean up Winsock
        return 1;  // Exit program
    }

    // ===== OPERATION PHASE (only openRead) =====
    printf("Enter the filename to read from the server: ");  // Prompt user for filename
    scanf("%255s", filename);  // Read filename from user input and get 255 characters max

    sprintf(sendbuf, "CM,openRead,%s", filename);  // Format command packet with filename
    send_packet(sock, sendbuf);  // Send file read request to server

    if (!receive_packet(sock, recvbuf, BUFFER_SIZE)) {  // Wait for server response with file content
        printf("Server disconnected\n");  // Print error if no response
        closesocket(sock);  // Close socket
        WSACleanup();  // Clean up Winsock
        return 1;  // Exit program
    }

    // Basic packet check
    if (strncmp(recvbuf, "SC,", 3) == 0) {  // Check if response is success code
        printf("\n--- File Content ---\n%s\n---------------------\n", recvbuf + 3);  // Display file content
    }
    else if (strncmp(recvbuf, "EE,", 3) == 0) {  // If response is error code...
        printf("Server error: %s\n", recvbuf + 3);  // Display error message
    }
    else {
        printf("Unknown server response\n");  // Print error for unknown response
    }

    // ===== CLOSING PHASE =====
    send_packet(sock, "End, Client disconnecting");  // Send disconnect message to server

    receive_packet(sock, recvbuf, BUFFER_SIZE);  // Receive server acknowledgment

    // Cleanup
    closesocket(sock);  // Close socket connection
    WSACleanup();  // Clean up Winsock resources

    printf("Connection closed.\n");  // Confirm connection closure
    return 0;  // Exit program successfully
}
