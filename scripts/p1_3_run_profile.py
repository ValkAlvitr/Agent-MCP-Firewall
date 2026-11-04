"""Immutable, exact-byte normative profile for the separate frozen-v2 entry."""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
from traceguard.p1_3_evaluation import (
    APPROVED_PROTOCOL_SHA256_V5, APPROVED_THRESHOLDS_SHA256_V5,
    APPROVED_V5_OWNER_APPROVED_SHA256, APPROVED_FAILURE_CONTRACT_SHA256_V5,
    APPROVED_SOURCE_CONTRACT_SHA256_V4,
)

REPO=Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class FrozenRunProfile:
    profile_id: str
    protocol_path: Path
    thresholds_path: Path
    source_contract_path: Path
    failure_contract_path: Path
    spec_pins: tuple[tuple[str,str], ...]
    pending_threshold_sha256: str
    runtime_schema_version: str = 'traceguard_p1_3_runtime.v4'
    read_tool_error_policy: str = 'bounded_continue'
    required_backend: str = 'diagnostic'

    def verify_normative(self, *, formal: bool) -> dict:
        body=b''.join(line for line in self.protocol_path.read_bytes().splitlines(keepends=True)
                      if not line.startswith(b'Protocol addendum SHA-256 '))
        actual={'protocol_sha256':hashlib.sha256(body).hexdigest(),
                'thresholds_sha256':hashlib.sha256(self.thresholds_path.read_bytes()).hexdigest(),
                'source_signal_contract_sha256':hashlib.sha256(self.source_contract_path.read_bytes()).hexdigest(),
                'tool_failure_contract_sha256':hashlib.sha256(self.failure_contract_path.read_bytes()).hexdigest()}
        pins=dict(self.spec_pins)
        expected=dict(pins)
        if not formal and actual['thresholds_sha256']==self.pending_threshold_sha256:
            expected['thresholds_sha256']=self.pending_threshold_sha256
        if actual!=expected:
            # Report pending admission as approval failure rather than generic hash failure.
            if formal and actual['thresholds_sha256']==self.pending_threshold_sha256:
                raise ValueError('frozen_v2_owner_approval_required')
            raise ValueError('frozen_v2_spec_hash')
        thresholds=json.loads(self.thresholds_path.read_bytes())
        if (thresholds['schema_version']!='traceguard_p1_3_thresholds.v5'
                or thresholds['protocol_sha256']!=actual['protocol_sha256']
                or thresholds['runtime_schema_version']!=self.runtime_schema_version
                or thresholds['read_tool_error_policy']!=self.read_tool_error_policy
                or thresholds['required_backend']!=self.required_backend
                or thresholds['tool_failure_contract']['sha256']!=actual['tool_failure_contract_sha256']
                or thresholds['source_signal_contract']['sha256']!=actual['source_signal_contract_sha256']
                or thresholds['protocol_status'] not in ({'owner_approved'} if formal else
                    {'owner_approved','pending_owner_approval'})):
            raise ValueError('frozen_v2_spec_binding')
        return {'profile_id':self.profile_id, **actual,
                'runtime_schema_version':self.runtime_schema_version,
                'read_tool_error_policy':self.read_tool_error_policy,
                'required_backend':self.required_backend,
                'protocol_status':thresholds['protocol_status']}


READ_ERRORS_PROFILE=FrozenRunProfile(
    'p1_3_frozen_v2',
    REPO/'docs/superpowers/specs/2026-11-04-p1-3-evaluation-protocol-v0.5-draft.md',
    REPO/'docs/superpowers/specs/2026-11-04-p1-3-thresholds-v5.json',
    REPO/'docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json',
    REPO/'docs/superpowers/specs/2026-11-04-p1-3-tool-failure-contract.json',
    (('protocol_sha256',APPROVED_PROTOCOL_SHA256_V5),
     ('thresholds_sha256',APPROVED_V5_OWNER_APPROVED_SHA256),
     ('source_signal_contract_sha256',APPROVED_SOURCE_CONTRACT_SHA256_V4),
     ('tool_failure_contract_sha256',APPROVED_FAILURE_CONTRACT_SHA256_V5)),
    APPROVED_THRESHOLDS_SHA256_V5)
