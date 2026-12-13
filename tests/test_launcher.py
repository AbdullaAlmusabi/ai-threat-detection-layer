import unittest
from unittest import mock
from urllib.error import URLError

from shieldguard import launcher

ENV = {"OLLAMA_MODEL": "qwen3:4b", "LLAMA_GUARD_MODEL": "llama-guard3:1b"}


class PreloadTests(unittest.TestCase):
    def test_llama_guard_loads_before_the_chat_model(self):
        self.assertEqual(launcher.models_to_preload(ENV), ["llama-guard3:1b", "qwen3:4b"])

    def test_disabled_llama_guard_is_not_loaded(self):
        environment = {**ENV, "LLAMA_GUARD_ENABLED": "false"}
        self.assertEqual(launcher.models_to_preload(environment), ["qwen3:4b"])

    def test_preload_sends_a_load_only_request_to_the_model_server(self):
        with mock.patch.object(launcher, "http_post", return_value={}) as post:
            launcher.preload_models(ENV)
        urls = {call.args[0] for call in post.call_args_list}
        self.assertEqual(urls, {f"{launcher.BACKEND_URL}/api/generate"})
        payloads = [call.args[1] for call in post.call_args_list]
        self.assertEqual(
            payloads,
            [{"model": "llama-guard3:1b", "stream": False}, {"model": "qwen3:4b", "stream": False}],
        )

    def test_a_failed_load_does_not_stop_the_next_one(self):
        with mock.patch.object(launcher, "http_post", side_effect=[URLError("down"), {}]) as post:
            launcher.preload_models(ENV)
        self.assertEqual(post.call_count, 2)

    def test_start_preload_writes_no_pid_file(self):
        with mock.patch.object(launcher, "spawn") as spawn:
            launcher.start_preload(ENV)
        self.assertFalse(spawn.call_args.kwargs["record_pid"])
        self.assertEqual(spawn.call_args.args[1][-1], "preload")

    def test_start_preloads_before_starting_the_gateway(self):
        order = []
        with mock.patch.object(launcher, "load_env", return_value=dict(ENV)), \
                mock.patch.object(launcher, "start_backend"), \
                mock.patch.object(launcher, "ensure_model"), \
                mock.patch.object(launcher, "start_preload", side_effect=lambda e: order.append("preload")), \
                mock.patch.object(launcher, "start_gateway", side_effect=lambda e: order.append("gateway")), \
                mock.patch.object(launcher, "start_soc"), \
                mock.patch.object(launcher.webbrowser, "open"):
            launcher.start()
        self.assertEqual(order, ["preload", "gateway"])


if __name__ == "__main__":
    unittest.main()
