from Crypto.PublicKey import RSA

def load_key(filename):
    with open(filename, 'rb') as f:
        return RSA.import_key(f.read())

receiver_private = load_key('receiver_private_key.pem')
receiver_public = load_key('receiver_public_key.pem')
sender_private = load_key('sender_private_key.pem')
sender_public = load_key('sender_public_key.pem')