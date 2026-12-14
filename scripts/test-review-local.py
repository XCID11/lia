from pathlib import Path
import runpy
import tempfile
import unittest
import json
api=runpy.run_path(str(Path(__file__).with_name('review-local.py')))

class Audit(unittest.TestCase):
    def test_evidence_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log'
            p.write_bytes(b'raw\n')
            h=api['digest'](p.read_bytes())
            receipt=dict(published_body_sha256=api['digest'](b'ok'),evidence=[dict(
                path='/other/log',record_id=5,indexed_sha256=h,verified_sha256=h,
                original_status='verified',offset_space='original',byte_offset=0,byte_length=3,start_line=1)])
            with self.assertRaises(ValueError):
                api['prepare']('ok',receipt,'question',{})
            inputs={'log':p}
            _,n,records=api['prepare']('ok',receipt,'question',inputs)
            self.assertEqual(records['E5']['text'],'raw')
            issue=dict(kind='unsupported',evidence=['E5'],reason='unproven',line=1)
            self.assertEqual(api['validate'](json.dumps(dict(issues=[issue])),n,records),[issue])
            for change in (dict(line=-1),dict(evidence=['E6']),dict(kind='other')):
                with self.assertRaises(ValueError):
                    api['validate'](json.dumps(dict(issues=[issue|change])),n,records)
            p.write_bytes(b'new\n')
            with self.assertRaises(ValueError):
                api['prepare']('ok',receipt,'question',inputs)
if __name__=='__main__':
    unittest.main()
