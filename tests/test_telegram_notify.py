"""Offline notification tests: all HTTP sessions and local config are mocked."""
import contextlib
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'LynkCoHelper'))
import lynkco_notify as notify


class TelegramNotificationTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.config = {'notify': {}}
        config_patch = patch.object(notify, 'load_env_data', return_value=self.config)
        config_patch.start()
        self.addCleanup(config_patch.stop)
        session_patch = patch.object(notify.requests, 'Session')
        self.session_factory = session_patch.start()
        self.addCleanup(session_patch.stop)
        self.session = self.session_factory.return_value.__enter__.return_value
        self.response = MagicMock(ok=True, status_code=200)
        self.response.json.return_value = {'ok': True, 'result': {'message_id': 1}}
        self.session.post.return_value = self.response

    def configure(self, chat_id='-1001234567890'):
        self.config['notify'] = {'telegramBotToken': '123456:fake-token', 'telegramChatId': chat_id}

    def test_unconfigured_does_not_open_session(self):
        self.assertEqual(notify.send_telegram_notification('title', 'body'), {'skipped': True})
        self.session_factory.assert_not_called()

    def test_partial_config_is_reported_without_request(self):
        for field in ('telegramBotToken', 'telegramChatId'):
            self.config['notify'] = {field: 'configured'}
            with self.assertRaisesRegex(ValueError, '同时配置'):
                notify.send_telegram_notification('title', 'body')
        self.session_factory.assert_not_called()

    def test_numeric_chat_and_literal_characters(self):
        self.configure(-1001234567890)
        result = notify.send_telegram_notification('签到', '✅ *bold* <tag> _name_', open_url='https://example.com')
        self.assertEqual(result, {'ok': True, 'message_count': 1})
        args, kwargs = self.session.post.call_args
        self.assertEqual(args[0], 'https://api.telegram.org/bot123456:fake-token/sendMessage')
        self.assertEqual(kwargs['json'], {'chat_id': '-1001234567890',
                         'text': '签到\n\n✅ *bold* <tag> _name_\n\n打开详情：https://example.com'})
        self.assertEqual(kwargs['timeout'], (5, 15))
        self.assertNotIn('trust_env', self.session.__dict__)  # Keep requests' default proxy behavior.

    def test_environment_overrides_file(self):
        self.configure()
        with patch.dict(os.environ, {'LYNKCO_TELEGRAM_BOT_TOKEN': ' 654321:env-token ',
                                     'LYNKCO_TELEGRAM_CHAT_ID': ' @my_channel '}):
            notify.send_telegram_notification('title', 'body')
        args, kwargs = self.session.post.call_args
        self.assertIn('/bot654321:env-token/', args[0])
        self.assertEqual(kwargs['json']['chat_id'], '@my_channel')

    def test_long_emoji_report_is_lossless_and_within_limit(self):
        self.configure()
        body = '😀' * 4096 + '中文结尾'
        result = notify.send_telegram_notification('报告', body)
        chunks = [call.kwargs['json']['text'] for call in self.session.post.call_args_list]
        self.assertEqual(''.join(chunks), '报告\n\n' + body)
        self.assertEqual(result['message_count'], len(chunks))
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(0 < len(s.encode('utf-16-le')) // 2 <= 4096 for s in chunks))

    def test_api_rejection_is_failure_even_with_http_200(self):
        self.configure()
        self.response.json.return_value = {'ok': False, 'description': 'Bad token 123456:fake-token'}
        with self.assertRaises(RuntimeError) as caught:
            notify.send_telegram_notification('title', 'body')
        self.assertNotIn('123456:fake-token', str(caught.exception))
        self.assertIn('[REDACTED]', str(caught.exception))

    def test_http_and_invalid_json_failures(self):
        self.configure()
        self.response.ok = False
        self.response.status_code = 401
        with self.assertRaisesRegex(RuntimeError, 'HTTP 401'):
            notify.send_telegram_notification('title', 'body')
        self.response.json.side_effect = ValueError('secret URL must not be logged')
        with self.assertRaisesRegex(RuntimeError, '非 JSON'):
            notify.send_telegram_notification('title', 'body')

    def test_transport_failure_is_redacted_and_preserves_other_results(self):
        self.configure()
        self.session.post.side_effect = notify.requests.exceptions.ConnectionError(
            'https://api.telegram.org/bot123456:fake-token/sendMessage failed')
        output = io.StringIO()
        with patch.object(notify, 'send_bark_notification', return_value={'code': 200}), \
                contextlib.redirect_stdout(output):
            results = notify.send_notifications('title', 'body')
        self.assertEqual(results['bark'], {'code': 200})
        self.assertIn('网络请求失败', results['telegram']['error'])
        self.assertNotIn('123456:fake-token', output.getvalue() + str(results))
        self.assertNotIn('未配置通知渠道', output.getvalue())

    def test_partial_delivery_reports_count_without_retry(self):
        self.configure()
        self.session.post.side_effect = [self.response, notify.requests.exceptions.Timeout('private URL')]
        with self.assertRaisesRegex(RuntimeError, '已发送 1 段'):
            notify.send_telegram_notification('title', 'x' * 5000)
        self.assertEqual(self.session.post.call_count, 2)

    def test_telegram_still_sends_after_other_channel_failure(self):
        self.configure()
        with patch.object(notify, 'send_bark_notification', side_effect=RuntimeError('Bark failed')), \
                contextlib.redirect_stdout(io.StringIO()):
            results = notify.send_notifications('title', 'body')
        self.assertTrue(results['telegram']['ok'])
        self.assertIn('error', results['bark'])


if __name__ == '__main__':
    unittest.main()
