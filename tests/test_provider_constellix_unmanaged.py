#
#
#

from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock, patch

from helpers import UNMANAGED, with_managed_by, without_managed_by

from octodns.provider import SupportsException
from octodns.record import Record
from octodns.zone import Zone

from octodns_constellix import ConstellixProvider

MANAGED = ({}, {'included': ['test']})
MSG = 'fallback without monitor'


class TestConstellixProviderUnmanaged(TestCase):
    def _provider(self, strict_supports):
        provider = ConstellixProvider(
            'test', 'api', 'secret', strict_supports=strict_supports
        )
        provider._client = Mock()
        provider._sonar = Mock()
        # a live, differing copy of the record
        provider._client.records.return_value = [
            {
                'id': 42,
                'type': 'A',
                'name': name,
                'ttl': 300,
                'recordOption': 'roundRobin',
                'value': ['9.9.9.9'],
            }
            for name in ('www', 'sub')
        ]
        return provider

    def _desired(self, octodns, name='www', sub_zones=[]):
        zone = Zone('unit.tests.', sub_zones)
        record = Record.new(
            zone,
            name,
            {
                'ttl': 300,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {
                            'fallback': 'two',
                            'values': [{'value': '1.2.3.5'}],
                        },
                        'two': {'values': [{'value': '1.2.3.6'}]},
                    },
                    'rules': [{'pool': 'one'}],
                },
                'octodns': octodns,
            },
            lenient=True,
        )
        zone.add_record(record, lenient=True)
        # something for the target to do regardless
        zone.add_record(
            Record.new(
                zone, 'other', {'ttl': 300, 'type': 'A', 'value': '2.3.4.5'}
            )
        )
        return zone, record

    def _plan(self, provider, zone):
        with patch.object(provider.log, 'warning') as warning:
            plan = provider.plan(zone)
        return plan, [c.args for c in warning.call_args_list]

    def _fallbacks(self, plan, name):
        record = next(r for r in plan.desired.records if r.name == name)
        return [p.data['fallback'] for p in record.dynamic.pools.values()]

    def _changes(self, plan):
        return sorted(
            (c.__class__.__name__, c.record.name) for c in plan.changes
        )

    @with_managed_by()
    def test_unmanaged(self):
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports=True)
                zone, record = self._desired(octodns)
                before = deepcopy(record.data)

                plan, warnings = self._plan(provider, zone)

                self.assertEqual([], warnings)
                # sub isn't in this desired zone, so it's deleted, www is left
                self.assertEqual(
                    [('Create', 'other'), ('Delete', 'sub')],
                    self._changes(plan),
                )
                provider.apply(plan)
                provider._client.record_delete.assert_called_once_with(
                    'unit.tests.', 'A', 42
                )
                provider._client.record_create.assert_called_once()
                self.assertEqual(
                    'other',
                    provider._client.record_create.call_args.args[2]['name'],
                )
                self.assertEqual(before, record.data)

    @with_managed_by()
    def test_managed(self):
        for octodns in MANAGED:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports=False)
                zone, record = self._desired(octodns)
                before = deepcopy(record.data)

                plan, warnings = self._plan(provider, zone)

                self.assertEqual(1, len(warnings))
                self.assertIn(MSG, warnings[0][1])
                self.assertEqual([None, None], self._fallbacks(plan, 'www'))
                self.assertIn(('Update', 'www'), self._changes(plan))
                self.assertEqual(before, record.data)

                provider = self._provider(strict_supports=True)
                with self.assertRaises(SupportsException) as ctx:
                    provider.plan(zone)
                self.assertIn(MSG, str(ctx.exception))

    @with_managed_by()
    def test_sub_zone_name(self):
        for strict_supports, octodns in [(True, c) for c in UNMANAGED] + [
            (False, c) for c in MANAGED
        ]:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports)
                zone, _ = self._desired(octodns, name='sub', sub_zones=['sub'])

                plan, _ = self._plan(provider, zone)

                self.assertEqual([None, None], self._fallbacks(plan, 'sub'))

    def test_old_core(self):
        with without_managed_by():
            for octodns in UNMANAGED:
                with self.subTest(octodns=octodns):
                    zone, _ = self._desired(octodns)

                    provider = self._provider(strict_supports=True)
                    with self.assertRaises(SupportsException) as ctx:
                        provider.plan(zone)
                    self.assertIn(MSG, str(ctx.exception))

                    provider = self._provider(strict_supports=False)
                    _, warnings = self._plan(provider, zone)
                    self.assertEqual(1, len(warnings))
                    self.assertIn(MSG, warnings[0][1])
