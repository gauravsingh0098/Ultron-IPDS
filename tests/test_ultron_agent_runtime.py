import unittest
from unittest.mock import patch

from altron.agent_runtime import AgentTool, UltronAgentRuntime


class FakeModel:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def chat_json(self, system, user):
        self.calls.append((system, user))
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


class AgentRuntimeTests(unittest.TestCase):
    def test_agent_runs_only_registered_tools_then_synthesizes_answer(self):
        model = FakeModel([
            {"final": False, "tool": "recent_incidents", "arguments": {"limit": 5}},
            {"final": True, "tool": "", "arguments": {},
             "answer": "One high severity incident was found. Evidence: recent_incidents.",
             "confidence": 88},
        ])
        tool_calls = []
        tools = [AgentTool(
            "recent_incidents", "List recent incidents",
            lambda args: tool_calls.append(args) or [{"id": "INC-1", "severity": "HIGH"}],
            required=("limit",),
        )]
        with patch("altron.agent_runtime.OllamaClient", return_value=model):
            runtime = UltronAgentRuntime(
                lambda: {"ai_provider": "ollama", "ollama_model": "test"}, tools)
            result = runtime.run("Review recent security incidents")
        self.assertEqual(tool_calls, [{"limit": 5}])
        self.assertEqual(result["classifier"], "local_ollama")
        self.assertEqual(result["result"]["confidence"], 88)
        self.assertEqual(result["result"]["steps"][0]["status"], "completed")
        self.assertEqual(len(model.calls), 2)
        self.assertIn("no host or network response action", result["safety"])

    def test_agent_rejects_unknown_tools_and_extra_arguments(self):
        called = []
        runtime = UltronAgentRuntime(
            lambda: {"ai_provider": "ollama"},
            [AgentTool("status", "Read status", lambda args: called.append(args) or {})],
        )
        self.assertFalse(runtime._invoke("run_shell", {}).get("ok"))
        self.assertFalse(runtime._invoke("status", {"command": "id"}).get("ok"))
        self.assertEqual(called, [])

    def test_tool_output_is_bounded_without_corrupting_json(self):
        runtime = UltronAgentRuntime(
            lambda: {"ai_provider": "ollama"},
            [AgentTool("large", "Large output", lambda args: {"data": "x" * 7000})],
        )
        outcome = runtime._invoke("large", {})
        self.assertTrue(outcome["ok"])
        self.assertTrue(outcome["result"]["truncated"])

    def test_auto_provider_falls_back_to_ollama_after_nvidia_failure(self):
        nvidia = FakeModel([RuntimeError("network unavailable")])
        ollama = FakeModel([{
            "final": True, "tool": "", "arguments": {},
            "answer": "The available local model handled the request.", "confidence": 60,
        }])
        with patch("altron.agent_runtime.NvidiaNimClient", return_value=nvidia), patch(
            "altron.agent_runtime.OllamaClient", return_value=ollama
        ):
            runtime = UltronAgentRuntime(
                lambda: {"ai_provider": "auto", "nvidia_model": "test/model",
                         "ollama_model": "test"}, 
                [AgentTool("status", "Read status", lambda args: {})],
            )
            result = runtime.run("Explain current ULTRON status")
        self.assertEqual(result["classifier"], "local_ollama")
        self.assertEqual(len(ollama.calls), 1)


if __name__ == "__main__":
    unittest.main()
