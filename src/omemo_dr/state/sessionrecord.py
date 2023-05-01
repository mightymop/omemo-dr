from __future__ import annotations

from typing import cast
from typing import Optional

import google.protobuf.message

from . import storageprotos_pb2 as storageprotos
from .sessionstate import SessionState
from .sessionstate import SessionStructureProto


class SessionRecord:
    ARCHIVED_STATES_MAX_LENGTH = 40

    def __init__(
        self,
        sessionState: Optional[SessionState] = None,
        serialized: Optional[bytes] = None,
    ) -> None:
        self.previousStates: list[SessionState] = []
        if sessionState:
            self.sessionState = sessionState
            self.fresh = False

        elif serialized:
            record = cast(RecordStructureProto, storageprotos.RecordStructure())
            record.ParseFromString(serialized)
            self.sessionState = SessionState(record.currentSession)
            self.fresh = False
            for previousStructure in record.previousSessions:
                self.previousStates.append(SessionState(previousStructure))

        else:
            self.fresh = True
            self.sessionState = SessionState()

    def has_session_state(self, version: int, aliceBaseKey: bytes) -> bool:
        if (
            self.sessionState.get_session_version() == version
            and aliceBaseKey == self.sessionState.get_alice_base_key()
        ):
            return True

        for state in self.previousStates:
            if (
                state.get_session_version() == version
                and aliceBaseKey == state.get_alice_base_key()
            ):
                return True

        return False

    def get_session_state(self) -> SessionState:
        return self.sessionState

    def get_previous_session_states(self) -> list[SessionState]:
        return self.previousStates

    def is_fresh(self) -> bool:
        return self.fresh

    def archive_current_state(self) -> None:
        self.promote_state(SessionState())

    def promote_state(self, promotedState: SessionState) -> None:
        self.previousStates.insert(0, self.sessionState)
        self.sessionState = promotedState
        if len(self.previousStates) > self.__class__.ARCHIVED_STATES_MAX_LENGTH:
            self.previousStates.pop()

    def set_state(self, sessionState: SessionState) -> None:
        self.sessionState = sessionState

    def serialize(self) -> bytes:
        previousStructures = [
            previousState.get_structure() for previousState in self.previousStates
        ]
        record = cast(RecordStructureProto, storageprotos.RecordStructure())
        record.currentSession.MergeFrom(self.sessionState.get_structure())
        record.previousSessions.extend(previousStructures)

        return record.SerializeToString()


class RecordStructureProto(google.protobuf.message.Message):
    currentSession: SessionStructureProto
    previousSessions: list[SessionStructureProto]
