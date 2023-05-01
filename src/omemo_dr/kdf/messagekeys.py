class MessageKeys:
    def __init__(
        self, cipher_key: bytes, mac_key: bytes, iv: bytes, counter: int
    ) -> None:
        self.cipher_key = cipher_key
        self.mac_key = mac_key
        self.iv = iv
        self.counter = counter

    def get_cipher_key(self) -> bytes:
        return self.cipher_key

    def get_mac_key(self) -> bytes:
        return self.mac_key

    def get_iv(self) -> bytes:
        return self.iv

    def get_counter(self) -> int:
        return self.counter
