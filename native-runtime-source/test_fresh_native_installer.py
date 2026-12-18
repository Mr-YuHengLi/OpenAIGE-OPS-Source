import contextlib
import importlib.util
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent


def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installer=load('install-native-system')
renderer=load('render-fresh-installer')


class FreshNativeInstallerTests(unittest.TestCase):
    def test_elf_header_requires_linux_amd64_layout(self):
        elf=bytearray(64)
        elf[:7]=b'\x7fELF\x02\x01\x01'
        elf[16:24]=b'\x02\x00\x3e\x00\x01\x00\x00\x00'
        elf[52:54]=b'\x40\x00'
        self.assertTrue(installer.native_elf_header_ok(elf))
        self.assertFalse(installer.native_elf_header_ok(b'\x7fELF'))
        elf[18:20]=b'\xb7\x00'
        self.assertFalse(installer.native_elf_header_ok(elf))

    def test_render_binds_exact_release_without_drifting_template(self):
        template=(HERE/'install-native-system.py').read_bytes()
        first=renderer.render_installer(template)
        self.assertEqual(first,renderer.render_installer(template))
        ns={'__name__':'rendered_candidate'}
        exec(compile(first,'candidate','exec'),ns)
        self.assertEqual((ns['VERSION'],ns['SCOPE'],ns['ORIGIN'],ns['FORMAT']),
                         (renderer.VERSION,renderer.SCOPE,renderer.SOURCE_COMMIT,renderer.STATE_FORMAT))
        self.assertEqual(installer.VERSION,'1.1.0')

    def test_invalid_utf8_fresh_password_does_not_record_reservation(self):
        options=SimpleNamespace(action='install',bundle='verified.zip',sha256='a'*64,
            panel_host='panel.example.test',cert='cert.pem',key='key.pem',ca='ca.pem',
            fixture_marker=None,password_stdin=True)
        with contextlib.ExitStack() as s:
            for name,out in [('unpack',('a'*64,{},{})),('lock',contextlib.nullcontext()),
                             ('lab_ns',''),('cert_input',(b'cert',b'ca')),('status_file',None),
                             ('pristine',None)]:
                s.enter_context(patch.object(installer,name,return_value=out))
            s.enter_context(patch.object(installer.argparse.ArgumentParser,'parse_args',return_value=options))
            s.enter_context(patch.object(installer.os,'geteuid',return_value=0))
            s.enter_context(patch.object(installer.os,'getuid',return_value=0))
            s.enter_context(patch.object(installer.os.path,'lexists',return_value=False))
            s.enter_context(patch.object(installer.os,'umask'))
            s.enter_context(patch.object(installer.platform,'freedesktop_os_release',return_value={'ID':'ubuntu','VERSION_ID':'24.04'}))
            s.enter_context(patch.object(installer.platform,'machine',return_value='x86_64'))
            s.enter_context(patch.object(installer.Path,'read_text',return_value='systemd'))
            s.enter_context(patch.object(installer.sys,'stdin',SimpleNamespace(buffer=io.BytesIO(b'x'*22+b'\xff\n'))))
            write=s.enter_context(patch.object(installer,'record'))
            provision=s.enter_context(patch.object(installer,'init_layout'))
            with self.assertRaisesRegex(installer.Refusal,'valid UTF-8'):
                installer.main()
            write.assert_not_called()
            provision.assert_not_called()


if __name__=='__main__':
    unittest.main()
