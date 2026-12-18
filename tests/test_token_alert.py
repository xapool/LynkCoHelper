# -*- coding: utf-8 -*-
"""refreshToken 不可用/过期时的 token 状态推送（离线，不访问网络）。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'LynkCoHelper'))

import lynkco_login
import lynkco_notify


class TokenAlertTests(unittest.TestCase):
    def setUp(self):
        lynkco_notify.reset_token_alert_state()
        self.sent = []
        # 拦掉真正的推送，只记录调用；tearDown 里还原，避免污染其它用例
        self._orig_send = lynkco_notify.send_notifications
        lynkco_notify.send_notifications = lambda title, markdown_body, **kw: (
            self.sent.append({'title': title, 'body': markdown_body}) or {'ok': True}
        )
        self._orig_load_env = lynkco_login.load_env_data
        self._orig_env_value = lynkco_login.env_value
        self._orig_cached = lynkco_login._cached_token_valid
        self._orig_refresh = lynkco_login.refresh_token

    def tearDown(self):
        lynkco_notify.reset_token_alert_state()
        lynkco_notify.send_notifications = self._orig_send
        lynkco_login.load_env_data = self._orig_load_env
        lynkco_login.env_value = self._orig_env_value
        lynkco_login._cached_token_valid = self._orig_cached
        lynkco_login.refresh_token = self._orig_refresh

    def test_report_marks_expired_token(self):
        body = lynkco_notify.build_token_alert_report(
            'refresh_expired',
            detail='user_refresh_invalid_expired',
            state={'token': 'bearer1234abcd',
                   'refreshToken': 'd34fc0a6-6c00-4672-b3c9-2f17a56b2e92',
                   'expireAt': 1797500241809, 'remainSec': -3000},
        )
        self.assertIn('refreshToken 已过期或无效', body)
        self.assertIn('…2e92', body)          # 只暴露末 4 位
        self.assertIn('已过期', body)
        self.assertIn('user_refresh_invalid_expired', body)
        self.assertIn('重新抓包', body)

    def test_report_without_any_credential(self):
        body = lynkco_notify.build_token_alert_report(
            'no_credential', state={'token': '', 'refreshToken': '', 'expireAt': None,
                                    'remainSec': None})
        self.assertIn('没有可用的 token 或 refreshToken', body)
        self.assertIn('**未配置**', body)

    def test_notify_dedupes_same_reason(self):
        lynkco_notify.notify_token_status('refresh_expired', detail='x')
        lynkco_notify.notify_token_status('refresh_expired', detail='x')
        self.assertEqual(len(self.sent), 1, '同一原因只应推一次')

    def test_notify_allows_force(self):
        lynkco_notify.notify_token_status('refresh_expired', force=True)
        lynkco_notify.notify_token_status('refresh_expired', force=True)
        self.assertEqual(len(self.sent), 2)

    def test_push_failure_does_not_raise(self):
        def boom(*a, **k):
            raise RuntimeError('network down')

        lynkco_notify.send_notifications = boom
        result = lynkco_notify.notify_token_status('refresh_failed')
        self.assertTrue(result.get('skipped'))

    def test_load_token_notifies_on_refresh_expired(self):
        """续期报 user_refresh_invalid_expired 时应推送 refresh_expired 并退回静态 token。"""
        lynkco_login.load_env_data = lambda: {'user': {'token': 'bearerstatic',
                                                       'refreshToken': 'rt',
                                                       'deviceId': 'dev'}}
        lynkco_login.env_value = lambda name, default='': ''
        lynkco_login._cached_token_valid = lambda user_data: ''

        def boom(rt, dev):
            raise RuntimeError("refreshToken 续期失败，接口返回: "
                               "{'code': 'user_refresh_invalid_expired'}")

        lynkco_login.refresh_token = boom
        self.assertEqual(lynkco_login.load_token(), 'bearerstatic')
        self.assertEqual(len(self.sent), 1)
        self.assertIn('refreshToken 已过期', self.sent[0]['title'])
        self.assertIn('user_refresh_invalid_expired', self.sent[0]['body'])

    def test_load_token_notifies_when_no_credential(self):
        lynkco_login.load_env_data = lambda: {'user': {}}
        lynkco_login.env_value = lambda name, default='': ''
        lynkco_login._cached_token_valid = lambda user_data: ''
        with self.assertRaises(RuntimeError):
            lynkco_login.load_token()
        self.assertEqual(len(self.sent), 1)
        self.assertIn('无可用 token', self.sent[0]['title'])

    def test_missing_device_id_is_reported(self):
        lynkco_login.load_env_data = lambda: {'user': {'token': 'bearerstatic',
                                                       'refreshToken': 'rt'}}
        lynkco_login.env_value = lambda name, default='': ''
        lynkco_login._cached_token_valid = lambda user_data: ''
        self.assertEqual(lynkco_login.load_token(), 'bearerstatic')
        self.assertEqual(len(self.sent), 1)
        self.assertIn('deviceId', self.sent[0]['title'])

    def test_cached_token_does_not_notify(self):
        lynkco_login.load_env_data = lambda: {'user': {'token': 'bearercached'}}
        lynkco_login.env_value = lambda name, default='': ''
        lynkco_login._cached_token_valid = lambda user_data: 'bearercached'
        self.assertEqual(lynkco_login.load_token(), 'bearercached')
        self.assertEqual(self.sent, [])


if __name__ == '__main__':
    unittest.main()
