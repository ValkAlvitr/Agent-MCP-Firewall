"""Temporary diagnostic entrypoint: active HTTP handler stacks, no locals."""
import json
import os
from pathlib import Path
import runpy
import signal
import sys
import threading
from collections import Counter
import traceguard.gateway_http as gateway

output = Path(os.environ.pop('TRACEGUARD_ACCEPTANCE_PROFILE'))
active = {}
stacks = Counter()
stop_event = threading.Event()
original_builder = gateway.build_gateway_handler

def build(*args, **kwargs):
    handler = original_builder(*args, **kwargs)
    original = handler.do_POST
    def post(self):
        tid = threading.get_ident()
        active[tid] = True
        try:
            return original(self)
        finally:
            active.pop(tid, None)
    handler.do_POST = post
    return handler

gateway.build_gateway_handler = build

def sample():
    while not stop_event.wait(.02):
        frames = sys._current_frames()
        for tid in list(active):
            frame = frames.get(tid)
            chain = []
            while frame is not None and len(chain) < 12:
                # Static code names only: no locals, arguments, source lines or IDs.
                chain.append(Path(frame.f_code.co_filename).name + ':' + frame.f_code.co_name)
                frame = frame.f_back
            if chain:
                stacks[' <- '.join(chain)] += 1
        del frames

thread = threading.Thread(target=sample, daemon=True)
thread.start()

def finish(*_):
    stop_event.set()
    thread.join(timeout=2)
    data = {'schema_version': 'active_handler_stack_samples.v1',
            'interval_seconds': .02, 'samples': sum(stacks.values()),
            'sampling_thread_stopped': not thread.is_alive(),
            'scope': 'Python sampler needs GIL; biased active-handler snapshots, not off-CPU durations or client slow-request attribution',
            'stacks': dict(stacks.most_common())}
    output.write_text(json.dumps(data))
    raise SystemExit(0)

signal.signal(signal.SIGTERM, finish)
runpy.run_module('traceguard.cli', run_name='__main__')
