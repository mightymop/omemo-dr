class MessageKeys:
    def __init__(
        self, cipherKey: bytes, macKey: bytes, iv: bytes, counter: int
    ) -> None:
        self.cipherKey = cipherKey
        self.macKey = macKey
        self.iv = iv
        self.counter = counter

    def get_cipher_key(self) -> bytes:
        return self.cipherKey

    def get_mac_key(self) -> bytes:
        return self.macKey

    def get_iv(self) -> bytes:
        return self.iv

    def get_counter(self) -> int:
        return self.counter
