# Secure Text Messaging Application Using DES and RSA Encryption

## Overview

This project is a secure text messaging application that combines **DES (Data Encryption Standard)** and **RSA (Rivest–Shamir–Adleman)** cryptography to ensure confidentiality, integrity, and authenticity of transmitted messages.

The application simulates communication between a sender and a receiver through a socket-based client-server architecture. A graphical user interface (GUI) built with Tkinter allows users to generate keys, encrypt messages, send data securely, decrypt received messages, and verify digital signatures.

## Features

### Message Confidentiality

* Messages are encrypted using the **DES algorithm in CFB mode**.
* A random DES session key and initialization vector (IV) are generated for each message.

### Secure Key Exchange

* The DES session key is encrypted using the receiver's **RSA-2048 public key**.
* Only the receiver can decrypt the DES key using their private key.

### Data Integrity

* A **SHA-256 hash** is generated from the ciphertext.
* The receiver verifies the hash before decryption to detect message tampering.

### Authentication and Digital Signature

* The sender signs their identity information using **RSA digital signatures (PKCS#1 v1.5)**.
* The receiver verifies the signature using the sender's public key.

### Graphical User Interface

* Sender GUI for:

  * Generating DES keys
  * Establishing handshake
  * Encrypting and sending messages
* Receiver GUI for:

  * Receiving encrypted messages
  * Decrypting messages
  * Verifying digital signatures

## Technologies Used

 Python 3           
## Project Structure

```text
BTL_ATBM/
│
├── client_socket.py          # Sender application
├── server_socket.py          # Receiver application
├── common.py                 # Cryptographic helper functions
├── keys.py                   # Key loading module
├── generate_keys_socket.py   # RSA key generation script
│
├── sender_private.pem
├── sender_public.pem
├── receiver_private.pem
└── receiver_public.pem
```

## Installation

### 1. Clone or Download the Project

```bash
git clone <repository-url>
cd BTL_ATBM
```

### 2. Install Required Libraries

```bash
pip install pycryptodome
```

Tkinter is included by default in most Python installations.

## How to Run

### Step 1: Generate RSA Keys

Run:

```bash
python generate_keys_socket.py
```

This generates:

```text
sender_private.pem
sender_public.pem
receiver_private.pem
receiver_public.pem
```

### Step 2: Start the Receiver (Server)

Open a terminal and run:

```bash
python server_socket.py
```

The server will listen on:

```text
127.0.0.1:65432
```

### Step 3: Start the Sender (Client)

Open another terminal and run:

```bash
python client_socket.py
```

### Step 4: Send Secure Messages

1. Perform handshake.
2. Generate a DES session key.
3. Enter Sender ID.
4. Enter the message.
5. Click Send.

### Step 5: Verify and Decrypt

On the receiver application:

1. Verify the digital signature.
2. Decrypt the message.
3. View the original plaintext.

## Security Workflow

```text
Sender
   │
   ├── Generate DES Session Key
   ├── Encrypt Message using DES-CFB
   ├── Encrypt DES Key using RSA Public Key
   ├── Sign Sender ID using RSA Private Key
   └── Send Packet
           │
           ▼
Receiver
   │
   ├── Verify SHA-256 Hash
   ├── Verify RSA Signature
   ├── Decrypt DES Key using RSA Private Key
   └── Decrypt Message using DES-CFB
```

## Educational Purpose

This project was developed for studying and demonstrating:

* Symmetric encryption (DES)
* Asymmetric encryption (RSA)
* Digital signatures
* Secure key exchange
* Integrity verification using SHA-256
* Socket programming in Python
* Secure communication protocols

