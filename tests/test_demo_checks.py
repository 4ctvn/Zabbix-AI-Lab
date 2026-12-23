"""Portable checks for evidence IDs and operator confirmation. No lab data."""
import unittest

from dashboard_ui.dispatch import PendingPlans
import v4_prompt as vp


class EvidenceChecks(unittest.TestCase):
    def setUp(self):
        self.ctx = dict(report_style='narrative-4.5', system_grounding=vp.SYSTEM_GROUNDING,
                        scope_filter={'host': 'host-a', 'window': '6h'})
        self.catalog = {'metric': ['E012', 'E013', 'E014', 'E015'], 'forecast_series': ['E099']}
        self.index = {key: dict(kind='metric', host='host-a') for key in self.catalog['metric']}
        self.index['E015']['host'] = 'host-b'
        self.index['E099'] = dict(kind='forecast', host='host-a')
        self.index['E080'] = dict(kind='metric', host='host-a')
        self.index['E001'] = dict(kind='host', host='host-b')

    def fix(self, refs, text=''):
        obj = dict(mode='system', priority_findings=[dict(refs=refs, detail=text)])
        return vp.restore_reference_prefixes(obj, self.ctx, self.catalog, self.index)

    def test_same_host_and_catalog(self):
        refs = ['E012', '013']
        fixed, ops = self.fix(refs)
        self.assertEqual(refs, ['E012', '013'])
        self.assertEqual(fixed['priority_findings'][0]['refs'], ['E012', 'E013'])
        self.assertEqual(len(ops), 1)
        self.assertFalse(self.fix(['E012', 'E013'])[1])

    def test_no_guesses(self):
        for ids in (['013'], ['E012','999'], ['E012','015'], ['E012','099'], ['E012','080'],
                    ['E012', '012'], ['E012','013','014'], ['E012','13'], ['E012',13],
                    ['E012','E013','013'], ['E012','０１３'], ['E012','013\n']):
            with self.subTest(ids=ids):
                clean, ops = self.fix(ids)
                self.assertEqual(clean['priority_findings'][0]['refs'], ids)
                self.assertEqual(ops, [])
        self.assertFalse(self.fix(['E012','013'], 'host-b')[1])
        self.ctx['scope_filter']['host'] = 'host-b'
        self.assertFalse(self.fix(['E012','013'])[1])

    def test_archive_unchanged(self):
        self.ctx['system_grounding'] = 'typed-events-12'
        self.assertFalse(self.fix(['E012','013'])[1])

    def test_confirmation_is_bound_once_and_expires(self):
        now = [0]
        queue = PendingPlans(ttl=120, clock=lambda: now[0])
        key = queue.put('first', 'web')
        self.assertIsNone(queue.take('other', key))
        self.assertEqual(queue.take('first', key), 'web')
        self.assertIsNone(queue.take('first', key))
        key = queue.put('first', 'win')
        now[0] = 120
        self.assertIsNone(queue.take('first', key))
