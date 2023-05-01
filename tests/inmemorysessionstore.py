from omemo_dr.state.sessionrecord import SessionRecord


class InMemorySessionStore:
    def __init__(self):
        self.sessions: dict[tuple[str, int], bytes] = {}

    def load_session(self, recipientId: str, deviceId: int) -> SessionRecord:
        if self.contains_session(recipientId, deviceId):
            return SessionRecord(serialized=self.sessions[(recipientId, deviceId)])
        else:
            return SessionRecord()

    def store_session(
        self, recipientId: str, deviceId: int, sessionRecord: SessionRecord
    ) -> None:
        self.sessions[(recipientId, deviceId)] = sessionRecord.serialize()

    def contains_session(self, recipientId: str, deviceId: int) -> bool:
        return (recipientId, deviceId) in self.sessions

    def delete_session(self, recipientId: str, deviceId: int) -> None:
        del self.sessions[(recipientId, deviceId)]

    def delete_all_sessions(self, recipientId: str) -> None:
        for k in self.sessions.keys():
            if k[0] == recipientId:
                del self.sessions[k]
