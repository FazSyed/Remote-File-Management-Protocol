---

# 📁 Remote File Management Protocol (RFMP)

A custom **application-layer protocol** implemented in **Python 3** (client & server) with an additional **C-based client**, designed to securely (or non-securely) manage files and directories on a remote server—similar in spirit to Telnet/SSH, but purpose-built for file operations.

---

## 🚀 Project Overview

**RFMP (Remote File Management Protocol)** enables a client to control a server for file management and folder management remotely using a structured packet-based protocol.

The protocol supports:

* Secure and non-secure communication modes
* Remote execution of system and file commands
* Encrypted file transfer using **AES / Caesar Cipher**
* Secure session key exchange using **RSA**
* Multi-language client support (**Python & C**)

---

## 🧩 Protocol Phases

RFMP operates in **three main phases**:

### 1️⃣ Setup Phase

Initial handshake and (optional) secure key exchange.

### 2️⃣ Operation Phase

Execution of file system and system commands.

### 3️⃣ Closing Phase

Graceful termination of the session.

---

## 🔐 Security Model

RFMP supports **optional secure communication**.

### Key Management

* **RSA**: Used for secure session key exchange
* **Session Key**: Used for encrypting file contents
* **Symmetric Encryption**:

  * AES Cipher
  * Caesar Cipher (educational/demo use)

### Security Flow

1. Client generates:

   * RSA public/private key pair
   * Session key
2. Server generates:

   * RSA public/private key pair
3. Server sends public key to client
4. Client encrypts session key using server public key
5. Server decrypts session key using private key
6. All file data is encrypted/decrypted using session key

---

## 📦 Packet Structure

All communication uses structured packets:

### Setup Phase Packets

#### Start Packet (Client → Server)

```
(SS, RFMP, v1.0, <secure_flag>)
```

* `secure_flag = 0` → no encryption
* `secure_flag = 1` → encryption required

#### Confirm Connection Packet (Server → Client)

```
(CC)
(CC, Server_Public_Key)
```

#### Encryption Packet (Client → Server)

```
(EC, Algorithm, Encrypted_Session_Key, username:Client_Public_Key)
```

---

### Operation Phase Packets

#### Command Packet

```
(CM, command_type, arguments)
```

Examples:

```
(CM, prompt, mkdir folder1)
(CM, prompt, ren oldName newName)
(CM, openWrite, data.txt)
(CM, openRead, data.txt)
```

#### Data Packet

```
(DP, text)
```

* `text` is encrypted if secure mode is enabled

#### Response Packets

* Success:

```
(SC)
```

* Error:

```
(EE, Error_Code, Description)
```

---

### Closing Phase Packet

```
(End)
```

### Server-Client Communication Diagram

<img width="624" height="552" alt="Picture1" src="https://github.com/user-attachments/assets/881fb4a5-8844-401e-8af3-f880d34e1700" />
<img width="624" height="649" alt="Picture2" src="https://github.com/user-attachments/assets/304baa46-7293-4b42-a1ed-82754ebae967" />
<img width="624" height="672" alt="Picture3" src="https://github.com/user-attachments/assets/586a8010-6fd9-44b6-a047-43aeacfc21db" />

---

## 🛠 Supported Commands

### File & Directory Management

| Command      | Description        |
| ------------ | ------------------ |
| `mkdir`      | Create directory   |
| `cd`         | Change directory   |
| `rmdir / rd` | Remove directory   |
| `del`        | Delete file        |
| `ren`        | Rename file/folder |
| `openRead`   | Read file contents |
| `openWrite`  | Write to file      |

### Additional System Commands (Examples)

* `ls`
* `pwd`
* `whoami`
* `date`
* `hostname`

---

## ⚠️ Error Handling

The server may respond with **Exception Event (EE)** packets.

### Example Error Codes

| Code | Meaning                             |
| ---- | ------------------------------------|
| 200  | File or directory Related Errors    |
| 201  | File Reading/Writing Related Errors |
| 202  | Unknown Command                     |
| 203  | Command Execution Related Errors    |

Packet format:

```
(EE, Error_Code, Description)
```

---

## 💻 Implementations

### 🐍 Python Server

* Handles client connections
* Executes commands
* Encrypts/decrypts data
* Manages session keys
* Sends responses

### 🐍 Python Client

* Interactive CLI
* Supports secure & non-secure modes
* Sends structured packets
* Displays server responses

### 🇨 C Client (Non-Secure)

* Lightweight implementation
* No encryption
* Supports **openRead** command only
* Fetches file contents from server

---

## 📂 Project Structure

```
RFMP/
├── server.py
├── client.py
├── client.c
├── data.txt
└── README.md
```

---

## ▶️ How to Run

### Start the Server

```bash
python3 server.py
```

### Run Python Client

```bash
python3 client.py
```

### Run C Client

```bash
gcc client.c -o client
./client
```

---

## 📌 Notes & Limitations

* Caesar Cipher is included for academic demonstration only
* Commands execute with server user permissions
* No authentication system beyond key exchange
* Not intended for production use

---

## 🎓 Academic Context

This project was developed as part of a **Computer Networks / Application Layer Protocol Design** assignment to demonstrate:

* Custom protocol design
* Client–server communication
* Secure key exchange
* Cross-language interoperability

---

## 📜 License

This project is for **educational purposes only**.

---
