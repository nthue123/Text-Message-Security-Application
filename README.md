# Secure Text Messaging Application Using DES and RSA Encryption

## Overview

This project is a secure text messaging application developed in Python that demonstrates the implementation of hybrid cryptography in client-server communication.

The system combines:

* **DES (Data Encryption Standard)** for message encryption.
* **RSA (2048-bit)** for secure key exchange.
* **SHA-256** for integrity verification.
* **RSA Digital Signatures** for sender authentication.

The application provides a graphical user interface (GUI) using Tkinter, allowing users to securely exchange encrypted messages over a network.

---


## Technologies Used

| Technology         | Purpose                             |
| ------------------ | ----------------------------------- |
| Python 3           | Core programming language           |
| Tkinter            | GUI development                     |
| Socket Programming | Client-server communication         |
| PyCryptodome       | Cryptographic operations            |
| DES-CFB            | Symmetric encryption                |
| RSA 2048-bit       | Key exchange and digital signatures |
| SHA-256            | Integrity verification              |
| Base64             | Data encoding                       |

---

## Project Structure

```text
Text-Message-Security-Application/
│
├── text message/
│   ├── client_socket.py
│   ├── server_socket.py
│   ├── common.py
│   ├── keys.py
│   ├── generate_keys_socket.py
│   ├── sender_private_key.pem
│   ├── sender_public_key.pem
│   ├── receiver_private_key.pem
│   └── receiver_public_key.pem
│
└── README.md
```

### File Description

| File                    | Description                         |
| ----------------------- | ----------------------------------- |
| client_socket.py        | Sender-side application             |
| server_socket.py        | Receiver-side application           |
| common.py               | Encryption and decryption utilities |
| keys.py                 | RSA key management functions        |
| generate_keys_socket.py | RSA key generation script           |
| *.pem                   | RSA public and private key files    |

---

## Installation

### Clone the Repository

```bash
git clone https://github.com/nthue123/Text-Message-Security-Application.git
cd Text-Message-Security-Application
```

### Create a Virtual Environment (Optional)

#### Windows

```bash
python -m venv venv
venv\Scripts\activate
```

#### Linux/macOS

```bash
python3 -m venv venv
source venv/bin/activate
```

### Install Required Dependencies

```bash
pip install pycryptodome
```

---

## Usage

### Step 1: Generate RSA Keys

Navigate to the project directory and run:

```bash
python generate_keys_socket.py
```

This will generate:

```text
sender_private_key.pem
sender_public_key.pem
receiver_private_key.pem
receiver_public_key.pem
```

---

### Step 2: Start the Receiver

Open a terminal and run:

```bash
python server_socket.py
```

The server will start listening for incoming connections.

---

### Step 3: Start the Sender

Open another terminal and run:

```bash
python client_socket.py
```

The sender interface will appear.

---

### Step 4: Send an Encrypted Message

1. Generate a DES key.
2. Perform the handshake process.
3. Enter the sender ID.
4. Type a message.
5. Click the Send button.

---

### Step 5: Verify and Decrypt

On the receiver side:

1. Verify the digital signature.
2. Validate message integrity.
3. Decrypt the received message.
4. View the original plaintext content.

---

## Communication Workflow

```text
Sender
   │
   ├── Generate DES Session Key
   │
   ├── Encrypt Message Using DES
   │
   ├── Encrypt DES Key Using RSA Public Key
   │
   ├── Generate Digital Signature
   │
   └── Send Data Packet
                 │
                 ▼
Receiver
   │
   ├── Verify SHA-256 Hash
   │
   ├── Verify RSA Signature
   │
   ├── Decrypt DES Key Using RSA Private Key
   │
   └── Decrypt Message
```

---

## Security Concepts Demonstrated

This project demonstrates the practical implementation of:

* Symmetric Encryption (DES)
* Asymmetric Encryption (RSA)
* Hybrid Cryptography
* Secure Key Exchange
* Digital Signatures
* Data Integrity Verification
* Client-Server Communication Security

