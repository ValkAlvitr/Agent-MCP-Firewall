"""Synthetic backend selection; no key, vault, provider or Docker access."""
import copy
import hashlib
import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def target_release():
    matrix = json.loads((REPO / 'demo/trusted_agent_host/agent-mcp-support.json').read_text())
    entry = copy.deepcopy(matrix['diagnostic_backend'])
    return {
        'diagnostic_backend': entry,
        'patch_sha256': entry['patch_sha256'],
        'package_lock_sha256': hashlib.sha256((REPO / 'deploy/filesystem-diagnostic/package-lock.json').read_bytes()).hexdigest(),
        'diagnostic_overlay_sha256': hashlib.sha256((REPO / 'demo/trusted_agent_host/compose.agent-diagnostic.yml').read_bytes()).hexdigest(),
    }


class TestBackendTarget:
    def test_official_selection_ignores_diagnostic_entry_and_preserves_default(self):
        from scripts.p1_3_backend_target import resolve_backend_target
        result = resolve_backend_target('official', {'diagnostic_backend': 'unusable'})
        assert result['name'] == 'official' and 'backend' not in result
        assert result['upstream']['package'] == '@modelcontextprotocol/server-filesystem'

    def test_diagnostic_requires_explicit_release_entry(self):
        from scripts.p1_3_backend_target import resolve_backend_target
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            resolve_backend_target('diagnostic', {})

    def test_diagnostic_binds_exact_release_and_checks_local_image(self, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target, verify_backend_image
        target = resolve_backend_target('diagnostic', target_release)
        assert target['backend'] == target_release['diagnostic_backend']
        assert target['package_lock_sha256'] == target_release['package_lock_sha256']
        seen = []
        def command(argv):
            seen.append(argv)
            return json.dumps([{'Id': target['backend']['image_id']}])
        verify_backend_image(target, command)
        assert seen == [['docker', 'image', 'inspect', target['backend']['image']]]
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            verify_backend_image(target, lambda argv: json.dumps([{'Id': 'sha256:' + '0'*64}]))

    @pytest.mark.parametrize('field', ['package_version', 'package_integrity', 'sdk_version',
        'sdk_integrity', 'supergateway_integrity', 'patch_sha256', 'tool_schema_hashes', 'image_id', 'image'])
    def test_support_drift_never_falls_back(self, target_release, field):
        from scripts.p1_3_backend_target import resolve_backend_target
        target_release['diagnostic_backend'][field] = 'changed'
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            resolve_backend_target('diagnostic', target_release)

    @pytest.mark.parametrize('field', ['patch_sha256', 'package_lock_sha256', 'diagnostic_overlay_sha256'])
    @pytest.mark.parametrize('mutation', ['missing', 'changed'])
    def test_release_file_pins_required(self, target_release, field, mutation):
        from scripts.p1_3_backend_target import resolve_backend_target
        if mutation == 'missing': target_release.pop(field)
        else: target_release[field] = '0'*64
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            resolve_backend_target('diagnostic', target_release)

    @pytest.mark.parametrize('entry', [None, [], 'bad', {'image_id': 'sha256:'+'z'*64}])
    def test_malformed_entry_is_bounded_error(self, target_release, entry):
        from scripts.p1_3_backend_target import resolve_backend_target
        target_release['diagnostic_backend'] = entry
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            resolve_backend_target('diagnostic', target_release)

    def test_unknown_target_is_rejected(self):
        from scripts.p1_3_backend_target import resolve_backend_target
        with pytest.raises(ValueError, match='^backend_target_invalid$'):
            resolve_backend_target('auto', {})

    def test_apply_diagnostic_copies_overlay_and_does_not_change_official(self, tmp_path, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target, configure_backend_target
        target = resolve_backend_target('diagnostic', target_release)
        runtime = SimpleNamespace(temp=tmp_path, env={}, compose=['docker','compose'])
        official_bytes = (REPO/'demo/trusted_agent_host/compose.agent.yml').read_bytes()
        configure_backend_target(runtime, target)
        overlay = tmp_path/'compose.agent-diagnostic.yml'
        assert overlay.read_bytes() == (REPO/'demo/trusted_agent_host/compose.agent-diagnostic.yml').read_bytes()
        assert runtime.compose[-2:] == ['-f', str(overlay)]
        assert runtime.env['TRACEGUARD_DIAGNOSTIC_IMAGE'] == target['backend']['image']
        assert (REPO/'demo/trusted_agent_host/compose.agent.yml').read_bytes() == official_bytes
        runtime = SimpleNamespace(temp=tmp_path, env={}, compose=['docker','compose'])
        configure_backend_target(runtime, resolve_backend_target('official', {}))
        assert runtime.compose == ['docker','compose'] and not runtime.env

    def test_changed_target_rejected_before_overlay_written(self, tmp_path, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target, configure_backend_target
        target = resolve_backend_target('diagnostic', target_release)
        target['backend']['image_id'] = 'sha256:' + '0'*64
        runtime = SimpleNamespace(temp=tmp_path, env={}, compose=['docker','compose'])
        with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
            configure_backend_target(runtime, target)
        assert not list(tmp_path.iterdir())

    def test_runtime_applies_target_inside_constructor_cleanup_guard(self, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target
        from scripts import run_p1_3_live as live
        target = resolve_backend_target('diagnostic', target_release)
        removed=[]
        def configure(runtime, selected):
            assert selected == target
            raise ValueError('synthetic_target_failure')
        def remove(runtime):
            removed.append(runtime.temp)
            shutil.rmtree(runtime.temp)
        with patch.object(live.Runtime, '_prepare_files'), \
             patch.object(live, 'configure_backend_target', side_effect=configure, create=True), \
             patch.object(live.Runtime, '_remove_temp', remove):
            with pytest.raises(ValueError, match='synthetic_target_failure'):
                live.Runtime('synthetic', 'unused', 'offline-only', backend_target=target)
        assert len(removed)==1 and not removed[0].exists()

    @pytest.fixture
    def backend_container(self, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target
        target = resolve_backend_target('diagnostic', target_release)
        container = {'Image': target['backend']['image_id'],
            'Config': {'Image': target['backend']['image'], 'User': '10001:10001'},
            'HostConfig': {'ReadonlyRootfs': True, 'CapDrop': ['ALL'],
                'SecurityOpt': ['no-new-privileges:true'], 'Privileged': False,
                'PortBindings': {}},
            'Mounts': [{'Type': 'volume', 'Name': 'fixture_workspace', 'Destination': '/workspace', 'RW': True},
                       {'Type': 'tmpfs', 'Destination': '/tmp', 'RW': True}],
            'NetworkSettings': {'Networks': {'fixture_backend': {}}, 'Ports': {}}}
        runtime = SimpleNamespace(project='fixture', backend_target=target)
        return runtime, container

    @pytest.mark.parametrize('mutation', [None, 'image', 'user', 'read_only', 'caps', 'privileged',
        'security', 'port', 'network', 'external', 'mount', 'config_image', 'volume', 'volume_owner'])
    def test_running_backend_identity_and_isolation(self, backend_container, mutation):
        from scripts.p1_3_backend_target import verify_running_backend
        runtime, container = backend_container
        if mutation=='image': container['Image']='sha256:'+'0'*64
        if mutation=='user': container['Config']['User']='0:0'
        if mutation=='read_only': container['HostConfig']['ReadonlyRootfs']=False
        if mutation=='caps': container['HostConfig']['CapDrop']=[]
        if mutation=='privileged': container['HostConfig']['Privileged']=True
        if mutation=='security': container['HostConfig']['SecurityOpt']=[]
        if mutation=='port': container['HostConfig']['PortBindings']={'8899/tcp': [{'HostPort': '8899'}]}
        if mutation=='network': container['NetworkSettings']['Networks']['other']={}
        if mutation=='mount': container['Mounts'].append({'Type': 'bind', 'Source': '/tmp', 'Destination': '/other'})
        if mutation=='config_image': container['Config']['Image']='other-image'
        if mutation=='volume': container['Mounts'][0]['Name']='unrelated_sensitive_volume'
        def command(argv):
            if argv == ['docker', 'volume', 'inspect', 'fixture_workspace']:
                return json.dumps([{'Name': 'fixture_workspace', 'Labels': {
                    'com.docker.compose.project': 'other' if mutation=='volume_owner' else 'fixture',
                    'com.docker.compose.volume': 'workspace'}}])
            assert argv == ['docker', 'network', 'inspect', 'fixture_backend']
            return json.dumps([{'Internal': mutation != 'external'}])
        if mutation:
            with pytest.raises(ValueError, match='^diagnostic_runtime_mismatch$'):
                verify_running_backend(runtime, container, command)
        else:
            assert verify_running_backend(runtime, container, command)['image_id'] == container['Image']
