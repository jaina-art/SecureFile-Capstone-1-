
import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# Function to create an encryption key
def create_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )

    key = kdf.derive(password.encode())
    return key


# Function to encrypt a file
def encrypt_file():

    file_path = filedialog.askopenfilename()

    if file_path == "":
        return

    password = password_entry.get()

    if password == "":
        messagebox.showerror("Error", "Enter a password first!")
        return

    try:
        # Read the original file
        with open(file_path, "rb") as file:
            data = file.read()

        # Generate random salt and nonce
        salt = os.urandom(16)
        nonce = os.urandom(12)

        # Create key and encrypt data
        key = create_key(password, salt)
        aes = AESGCM(key)

        encrypted_data = aes.encrypt(nonce, data, None)

        # Save encrypted file
        output_path = file_path + ".sfile"

        with open(output_path, "wb") as file:
            file.write(salt + nonce + encrypted_data)

        status_label.config(text="Encryption successful!")

        messagebox.showinfo(
            "Success",
            "Your file has been encrypted!"
        )

    except Exception as error:
        messagebox.showerror("Error", str(error))


# Function to decrypt a file
def decrypt_file():

    file_path = filedialog.askopenfilename()

    if file_path == "":
        return

    password = password_entry.get()

    if password == "":
        messagebox.showerror("Error", "Enter a password first!")
        return

    try:
        # Read encrypted file
        with open(file_path, "rb") as file:
            encrypted_data = file.read()

        if len(encrypted_data) < 44:
            raise ValueError("Invalid encrypted file!")

        # Separate salt, nonce and encrypted data
        salt = encrypted_data[:16]
        nonce = encrypted_data[16:28]
        data = encrypted_data[28:]

        # Create the same key
        key = create_key(password, salt)
        aes = AESGCM(key)

        # Decrypt the data
        original_data = aes.decrypt(nonce, data, None)

        # Create output file name
        if file_path.endswith(".sfile"):
            output_path = file_path[:-6] + ".decrypted"
        else:
            output_path = file_path + ".decrypted"

        # Save original data
        with open(output_path, "wb") as file:
            file.write(original_data)

        status_label.config(text="Decryption successful!")

        messagebox.showinfo(
            "Success",
            "Your file has been decrypted!"
        )

    except Exception:
        status_label.config(text="Decryption failed!")

        messagebox.showerror(
            "Error",
            "Incorrect password or invalid file!"
        )


# Create the main application window
root = tk.Tk()
root.title("SecureFile")
root.geometry("500x350")
root.configure(bg="#172033")

# Application heading
heading = tk.Label(
    root,
    text="SECUREFILE",
    font=("Arial", 24, "bold"),
    bg="#243456",
    fg="white"
)
heading.pack(pady=20)

# Description
description = tk.Label(
    root,
    text="File Encryption and Decryption Tool",
    font=("Arial", 12),
    bg="#172033",
    fg="white"
)
description.pack()

# Password label
password_label = tk.Label(
    root,
    text="Enter Password:",
    bg="#172033",
    fg="white"
)
password_label.pack(pady=10)

# Password input box
password_entry = tk.Entry(
    root,
    show="*",
    width=30
)
password_entry.pack(pady=5)

# Encryption button
encrypt_button = tk.Button(
    root,
    text="Encrypt File",
    command=encrypt_file,
    width=25,
    bg="#2563eb",
    fg="white"
)
encrypt_button.pack(pady=10)

# Decryption button
decrypt_button = tk.Button(
    root,
    text="Decrypt File",
    command=decrypt_file,
    width=25,
    bg="#059669",
    fg="white"
)
decrypt_button.pack()

# Status message
status_label = tk.Label(
    root,
    text="Status: Ready",
    bg="#172033",
    fg="#4ade80"
)
status_label.pack(pady=20)

# Start the application
root.mainloop()
