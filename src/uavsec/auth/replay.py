"""Tekrar (replay) saldırısı koruması: kayan pencere (IPsec/DTLS'teki gibi).

ÖNEMLİ: Pencereyi yalnızca AEAD doğrulaması BAŞARILI olduktan sonra güncelleyin;
aksi halde saldırgan sahte yüksek seq ile pencereyi kaydırıp gerçek paketleri düşürtebilir.
"""


class ReplayWindow:
    def __init__(self, size: int = 1024):
        self.size = size
        self.top = -1
        self._seen: set[int] = set()

    def accept(self, seq: int) -> bool:
        if seq > self.top:
            self.top = seq
        elif seq <= self.top - self.size or seq in self._seen:
            return False
        self._seen.add(seq)
        if len(self._seen) > 2 * self.size:
            low = self.top - self.size
            self._seen = {s for s in self._seen if s > low}
        return True
