import sys
import os
from io import BytesIO
from PIL import Image
from PyQt5 import QtWidgets, QtGui, QtCore
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import base64
import secrets

# ----------------- Utility functions -----------------
def derive_key_from_password(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key

def encrypt_message(message: bytes, password: str) -> bytes:
    salt = secrets.token_bytes(16)
    key = derive_key_from_password(password, salt)
    f = Fernet(key)
    token = f.encrypt(message)
    return salt + token

def decrypt_message(data: bytes, password: str) -> bytes:
    if len(data) < 17:
        raise ValueError("Encrypted payload too short")
    salt = data[:16]
    token = data[16:]
    key = derive_key_from_password(password, salt)
    f = Fernet(key)
    return f.decrypt(token)

# ----------------- Steganography (LSB) -----------------
def _to_bitstring(data: bytes) -> str:
    return ''.join(f'{byte:08b}' for byte in data)

def _from_bitstring(bitstr: str) -> bytes:
    b = bytearray()
    for i in range(0, len(bitstr), 8):
        byte = bitstr[i:i+8]
        if len(byte) < 8:
            break
        b.append(int(byte, 2))
    return bytes(b)

def capacity_in_bits(img: Image.Image) -> int:
    w, h = img.size
    return w * h * 3

def encode_lsb(img: Image.Image, payload: bytes) -> Image.Image:
    if img.mode != 'RGB':
        img = img.convert('RGB')
    w, h = img.size
    cap = capacity_in_bits(img)
    payload_len = len(payload)
    header = payload_len.to_bytes(4, byteorder='big')
    full = header + payload
    bits = _to_bitstring(full)
    if len(bits) > cap:
        raise ValueError(f"Payload too large to fit. Need {len(bits)} bits, capacity {cap} bits.")
    encoded = img.copy()
    pixels = encoded.load()
    idx = 0
    for y in range(h):
        for x in range(w):
            if idx >= len(bits):
                break
            r, g, b = pixels[x, y]
            channels = [r, g, b]
            new_channels = []
            for c in channels:
                if idx < len(bits):
                    bit = int(bits[idx])
                    new_c = (c & ~1) | bit
                    new_channels.append(new_c)
                    idx += 1
                else:
                    new_channels.append(c)
            pixels[x, y] = tuple(new_channels)
        if idx >= len(bits):
            break
    return encoded

def decode_lsb(img: Image.Image) -> bytes:
    if img.mode != 'RGB':
        img = img.convert('RGB')
    w, h = img.size
    pixels = img.load()
    bits = []
    for y in range(h):
        for x in range(w):
            r, g, b = pixels[x, y]
            bits.append(str(r & 1))
            bits.append(str(g & 1))
            bits.append(str(b & 1))
    bitstr = ''.join(bits)
    header_bits = bitstr[:32]
    if len(header_bits) < 32:
        raise ValueError("Image too small or corrupted (no header)")
    payload_len = int(header_bits, 2)
    total_bits_needed = 32 + payload_len * 8
    if total_bits_needed > len(bitstr):
        raise ValueError("Truncated or corrupted payload")
    payload_bits = bitstr[32:32 + payload_len * 8]
    payload = _from_bitstring(payload_bits)
    return payload

# ----------------- Helpers for hiding images -----------------
def image_to_bytes(img: Image.Image) -> bytes:
    buf = BytesIO()
    img.save(buf, format='PNG')
    return buf.getvalue()

def bytes_to_image(data: bytes) -> Image.Image:
    return Image.open(BytesIO(data)).convert("RGB")

# ----------------- PyQt5 GUI -----------------
class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Top-Secret")
        self.setMinimumSize(1600, 950)

        self.image: Image.Image | None = None
        self.encoded_image: Image.Image | None = None
        self.secret_image_path: str | None = None

        # -------- Central Layout --------
        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        main_layout = QtWidgets.QHBoxLayout(central)

        # -------- Left Panel (Preview) --------
        left = QtWidgets.QVBoxLayout()
        main_layout.addLayout(left, 2)

        self.preview_scroll = QtWidgets.QScrollArea()
        self.preview_label = QtWidgets.QLabel("No image loaded")
        self.preview_label.setAlignment(QtCore.Qt.AlignCenter)
        self.preview_label.setMinimumSize(600, 500)
        self.preview_label.setObjectName("preview_label")
        self.preview_scroll.setWidgetResizable(True)
        self.preview_scroll.setWidget(self.preview_label)
        left.addWidget(self.preview_scroll, 8)

        clear_btn = QtWidgets.QPushButton("🧹 Clear")
        clear_btn.setMinimumHeight(45)
        clear_btn.clicked.connect(self.clear_all)
        left.addWidget(clear_btn)

        # -------- Right Panel (Controls) --------
        right_card = QtWidgets.QFrame()
        right_card.setObjectName("right_card")
        right_layout = QtWidgets.QVBoxLayout(right_card)
        main_layout.addWidget(right_card, 1)

        open_btn = QtWidgets.QPushButton("📂 Open Image")
        open_btn.setMinimumHeight(50)
        open_btn.clicked.connect(self.open_image)
        right_layout.addWidget(open_btn)

        lbl_msg = QtWidgets.QLabel("Secret Message")
        lbl_msg.setObjectName("section_label")
        right_layout.addWidget(lbl_msg)

        self.msg_text = QtWidgets.QPlainTextEdit()
        self.msg_text.setPlaceholderText("Type secret message...")
        self.msg_text.setMaximumHeight(400)
        right_layout.addWidget(self.msg_text)

        lbl_pw = QtWidgets.QLabel("Password (optional)")
        lbl_pw.setObjectName("section_label")
        right_layout.addWidget(lbl_pw)

        self.pw_input = QtWidgets.QLineEdit()
        self.pw_input.setEchoMode(QtWidgets.QLineEdit.Password)
        self.pw_input.setPlaceholderText("Enter password for encryption")
        right_layout.addWidget(self.pw_input)

        # Buttons
        self.encode_text_btn = QtWidgets.QPushButton("🔐 Encode Text")
        self.hide_img_btn = QtWidgets.QPushButton("🖼 Hide Image")
        self.encode_both_btn = QtWidgets.QPushButton("💾 Encode Text + Image")
        self.save_btn = QtWidgets.QPushButton("💾 Save Encoded Image")
        self.decode_btn = QtWidgets.QPushButton("🔎 Decode")

        for b in [self.encode_text_btn, self.hide_img_btn, self.encode_both_btn, self.save_btn, self.decode_btn]:
            b.setMinimumHeight(45)
            right_layout.addWidget(b)

        # Connect signals
        self.encode_text_btn.clicked.connect(self._encode_text)
        self.hide_img_btn.clicked.connect(self.hide_image_flow)
        self.encode_both_btn.clicked.connect(self.encode_text_and_image)
        self.save_btn.clicked.connect(self.save_encoded)
        self.decode_btn.clicked.connect(self.decode_flow)

        # -------- Status Bar --------
        self.status = QtWidgets.QStatusBar()
        self.setStatusBar(self.status)

        # -------- Fixed Stylesheet (Merged) --------
        self.setStyleSheet("""
        QMainWindow {
            border-image: url(projectimage.png) 0 0 0 0 stretch stretch;
        }
        QLabel#preview_label {
            border:2px dashed #aaa; 
            border-radius:12px; 
            background-color: #d3d3d3;  /* light gray */
            color:#000;
            font-size:22px;
            font-weight:bold;
            font-family: "Segoe UI";
        }
        QLabel {
            font-size:15px; 
            color:#fff; 
            font-family: "Segoe UI";
        }
        QLabel#section_label {
            font-weight: bold;
            font-size:17px;
            color:#00e6ff;
        }
        QPlainTextEdit, QLineEdit {
            border:2px solid rgba(255,255,255,0.2); 
            border-radius:10px; 
            background:rgba(0,0,0,180); 
            font-size:15px; 
            color:#fff; 
            padding:8px;
        }
        QPushButton {
            background:rgba(0,0,0,150);
            border:2px solid #00e6ff;
            border-radius:10px; 
            color:#00e6ff; 
            font-size:15px; 
            padding:8px;
            font-family: "Segoe UI";
        }
        QPushButton:hover {
            background:#00e6ff; 
            color:#000;
        }
        QStatusBar {
            background-color:rgba(0,0,0,150); 
            color:black;  
            font-weight:bold; 
            font-family:"Consolas";
        }
        QFrame#right_card {
            background-color: rgba(0,0,0,160);
            border-radius: 15px;
            padding: 15px;
        }
        QMessageBox QLabel {   
            color: black;
        }
        QMessageBox QPushButton {   
            color: black;
        }
        """)

    # -------- GUI Methods --------
    def open_image(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Open image", "", "Images (*.png *.bmp *.jpg *.jpeg)")
        if not path:
            return
        try:
            img = Image.open(path).convert('RGB')
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Error", f"Could not open image:\n{e}")
            return
        self.image = img
        self.encoded_image = None
        self._refresh_preview()
        self.status.showMessage(f"Loaded image: {os.path.basename(path)} — size: {img.size[0]}x{img.size[1]}")

    def save_encoded(self):
        if not self.encoded_image:
            QtWidgets.QMessageBox.warning(self, "No encoded image", "No encoded image to save. Encode first.")
            return
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save encoded image", "encoded.png", "PNG Image (*.png)")
        if not path:
            return
        try:
            self.encoded_image.save(path, format='PNG')
            self.status.showMessage(f"Saved encoded image: {path}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Error saving", str(e))

    def clear_all(self):
        self.image = None
        self.encoded_image = None
        self.secret_image_path = None
        self.msg_text.clear()
        self.pw_input.clear()
        self.preview_label.setPixmap(QtGui.QPixmap())
        self.preview_label.setText("No image loaded")
        self.status.showMessage("Cleared")

    def _refresh_preview(self, pil_img=None):
        img = pil_img or self.image
        if img is None:
            self.preview_label.setPixmap(QtGui.QPixmap())
            self.preview_label.setText("No image loaded")
            return
        try:
            if img.mode != "RGB":
                img = img.convert("RGB")
            data = img.tobytes("raw", "RGB")
            qimg = QtGui.QImage(data, img.width, img.height, 3*img.width, QtGui.QImage.Format_RGB888)
            pix = QtGui.QPixmap.fromImage(qimg)
            pix = pix.scaled(600, 500, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation)
            self.preview_label.setPixmap(pix)
            self.preview_label.setText("")
        except Exception as e:
            self.preview_label.setPixmap(QtGui.QPixmap())
            self.preview_label.setText("⚠️ Failed to load preview")
            print("Preview error:", e)

    # -------- Encode/Decode Methods --------
    def _encode_text(self):
        if not self.image:
            QtWidgets.QMessageBox.warning(self, "No image", "Please open an image first.")
            return
        text = self.msg_text.toPlainText().encode('utf-8')
        if not text:
            QtWidgets.QMessageBox.warning(self, "No message", "Enter a message to encode.")
            return
        password = self.pw_input.text().strip()
        try:
            payload = text
            if password:
                payload = encrypt_message(payload, password)
            encoded = encode_lsb(self.image, payload)
            self.encoded_image = encoded
            self._refresh_preview(encoded)
            QtWidgets.QMessageBox.information(self, "Success", "Message encoded. Save as PNG.")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Encoding failed", str(e))

    def hide_image_flow(self):
        if not self.image:
            QtWidgets.QMessageBox.warning(self, "No base image", "Open a base image first.")
            return
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select image to hide", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if not path:
            return
        try:
            secret_img = Image.open(path).convert("RGB")
            payload = image_to_bytes(secret_img)
            password = self.pw_input.text().strip()
            if password:
                payload = encrypt_message(payload, password)
            encoded = encode_lsb(self.image, payload)
            self.encoded_image = encoded
            self._refresh_preview(encoded)
            QtWidgets.QMessageBox.information(self, "Success", "Secret image hidden. Save as PNG.")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Hiding failed", str(e))

    def encode_text_and_image(self):
        if not self.image:
            QtWidgets.QMessageBox.warning(self, "No base image", "Open a base image first.")
            return
        text = self.msg_text.toPlainText().encode('utf-8')
        password = self.pw_input.text().strip()
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select image to hide with text", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if not path:
            return
        try:
            secret_img = Image.open(path).convert("RGB")
            img_bytes = image_to_bytes(secret_img)
            if password and text:
                text = encrypt_message(text, password)
            text_len = len(text).to_bytes(4, 'big')
            payload = b"BOTH" + text_len + text + img_bytes
            encoded = encode_lsb(self.image, payload)
            self.encoded_image = encoded
            self._refresh_preview(encoded)
            QtWidgets.QMessageBox.information(self, "Success", "Text + Image encoded. Save as PNG.")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Encoding failed", str(e))

    def decode_flow(self):
        if not self.image:
            QtWidgets.QMessageBox.warning(self, "No image", "Open an encoded image first.")
            return
        password = self.pw_input.text().strip()
        try:
            payload = decode_lsb(self.image)
            if payload.startswith(b"BOTH"):
                text_len = int.from_bytes(payload[4:8], 'big')
                text_bytes = payload[8:8+text_len]
                img_bytes = payload[8+text_len:]
                try:
                    if password:
                        text_bytes = decrypt_message(text_bytes, password)
                    text_msg = text_bytes.decode('utf-8')
                except Exception:
                    text_msg = "(Encrypted text or wrong password)"
                self.msg_text.setPlainText(text_msg)
                secret_img = bytes_to_image(img_bytes)
                self._refresh_preview(secret_img)
                path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save extracted image", "decoded_secret.png", "PNG Image (*.png)")
                if path:
                    secret_img.save(path, format="PNG")
                    QtWidgets.QMessageBox.information(self, "Saved", f"Hidden image saved as {path}")
            else:
                try:
                    if password:
                        payload = decrypt_message(payload, password)
                    text_msg = payload.decode('utf-8')
                    self.msg_text.setPlainText(text_msg)
                    QtWidgets.QMessageBox.information(self, "Decoded Text", text_msg)
                except Exception:
                    secret_img = bytes_to_image(payload)
                    self._refresh_preview(secret_img)
                    path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save extracted image", "decoded_secret.png", "PNG Image (*.png)")
                    if path:
                        secret_img.save(path, format="PNG")
                        QtWidgets.QMessageBox.information(self, "Saved", f"Hidden image saved as {path}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Decoding failed", str(e))

# -------- Run --------
if __name__ == '__main__':
    app = QtWidgets.QApplication(sys.argv)
    win = MainWindow()
    win.show()
    sys.exit(app.exec_())
