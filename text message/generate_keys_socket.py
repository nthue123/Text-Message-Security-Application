from Crypto.PublicKey import RSA

# ===== Sender Key Pair =====
sender_key = RSA.generate(2048)

with open("sender_private_key.pem", "wb") as f:
    f.write(sender_key.export_key())

with open("sender_public_key.pem", "wb") as f:
    f.write(sender_key.publickey().export_key())

# ===== Receiver Key Pair =====
receiver_key = RSA.generate(2048)

with open("receiver_private_key.pem", "wb") as f:
    f.write(receiver_key.export_key())

with open("receiver_public_key.pem", "wb") as f:
    f.write(receiver_key.publickey().export_key())

print("RSA key pairs generated successfully!")