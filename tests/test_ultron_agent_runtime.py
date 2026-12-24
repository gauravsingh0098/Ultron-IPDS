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
            {"final": False, "tool": "recent_incidents", "arguments": {"limit": 5},
             "answer": "", "confidence": 0},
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

    def test_tool_argument_types_are_enforced_before_handler_execution(self):
        called = []
        runtime = UltronAgentRuntime(
            lambda: {"ai_provider": "ollama"},
            [AgentTool("list_items", "List items", lambda args: called.append(args) or {},
                       required=("limit",))],
        )
        self.assertFalse(runtime._invoke("list_items", {"limit": "five"})["ok"])
        self.assertFalse(runtime._invoke("list_items", {"limit": True})["ok"])
        self.assertTrue(runtime._invoke("list_items", {"limit": 5})["ok"])
        self.assertEqual(called, [{"limit": 5}])

    def test_model_output_schema_rejects_malformed_or_extra_fields(self):
        valid = {"final":True,"tool":"","arguments":{},"answer":"Supported answer","confidence":80}
        self.assertEqual(UltronAgentRuntime._validate_response(valid), valid)
        with self.assertRaises(RuntimeError):
            UltronAgentRuntime._validate_response(dict(valid, confidence="80"))
        with self.assertRaises(RuntimeError):
            UltronAgentRuntime._validate_response(dict(valid, hidden_reasoning="private"))
        with self.assertRaises(RuntimeError):
            UltronAgentRuntime._validate_response(dict(valid, final="true"))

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



class MultiAgentOrchestratorTests(unittest.TestCase):
    def test_routes_to_specialist_with_role_scoped_tools(self):
        from altron.agent_runtime import UltronMultiAgentOrchestrator
        from altron.agent_runtime import SpecialistProfile
        tools = [
            AgentTool("investigate_incident", "Investigate", lambda args: {}),
            AgentTool("analyze_pcap", "PCAP", lambda args: {}),
            AgentTool("lookup_indicator", "IOC", lambda args: {}),
            AgentTool("propose_protection", "Plan", lambda args: {}),
        ]
        profiles = (
            SpecialistProfile("forensics", "Forensics", ("pcap",), ("analyze_pcap",)),
            SpecialistProfile("threat_intelligence", "Threat intelligence", ("ioc",), ("lookup_indicator",)),
            SpecialistProfile("response_planning", "Response planning", ("containment",),
                              ("propose_protection", "investigate_incident")),
        )
        orchestrator = UltronMultiAgentOrchestrator(lambda: {"ai_provider":"ollama"}, tools,
                                                    profiles=profiles)
        self.assertEqual(orchestrator.route("Analyze this PCAP evidence").name, "forensics")
        self.assertEqual(orchestrator.route("Check IOC reputation").name, "threat_intelligence")
        profile = orchestrator.route("Plan containment response")
        self.assertEqual(profile.name, "response_planning")
        self.assertIn("propose_protection", profile.allowed_tools)
        self.assertNotIn("analyze_pcap", profile.allowed_tools)

    def test_run_uses_selected_specialist_tool_catalog(self):
        from altron.agent_runtime import SpecialistProfile, UltronMultiAgentOrchestrator
        model = FakeModel([
            {"final":False,"tool":"analyze_pcap","arguments":{"filename":"capture.pcap"},
             "answer":"","confidence":0},
            {"final":True,"tool":"","arguments":{},"answer":"PCAP metadata inspected.","confidence":70},
        ])
        tools = [
            AgentTool("analyze_pcap","Inspect PCAP",lambda args: {"packets":3},required=("filename",)),
            AgentTool("lookup_indicator","Lookup IOC",lambda args: {"known":False},required=("indicator",)),
        ]
        profiles = (SpecialistProfile("forensics","Forensics specialist",("pcap",),("analyze_pcap",)),)
        orchestrator = UltronMultiAgentOrchestrator(
            lambda:{"ai_provider":"ollama"},tools,profiles=profiles)
        with patch("altron.agent_runtime.OllamaClient",return_value=model):
            result = orchestrator.run("Inspect this PCAP")
        self.assertEqual(result["specialist"],"forensics")
        self.assertEqual(result["specialist_permissions"],["analyze_pcap"])
        self.assertIn('"name": "analyze_pcap"',model.calls[0][0])
        self.assertNotIn('"name": "lookup_indicator"',model.calls[0][0])

    def test_default_triage_specialist_includes_threat_hunting_requests(self):
        from altron.agent_runtime import UltronMultiAgentOrchestrator
        profile = next(item for item in UltronMultiAgentOrchestrator.DEFAULT_PROFILES
                       if item.name == "triage")
        self.assertIn("hunt", profile.keywords)
        self.assertIn("list_recent_incidents", profile.allowed_tools)

    def test_rejects_profiles_that_escalate_tool_permissions(self):
        from altron.agent_runtime import SpecialistProfile, UltronMultiAgentOrchestrator
        tools = [AgentTool("status", "Read status", lambda args: {})]
        profile = SpecialistProfile("bad", "bad", ("bad",), ("run_shell",))
        with self.assertRaises(ValueError):
            UltronMultiAgentOrchestrator(lambda: {}, tools, profiles=(profile,))


if __name__ == "__main__":
    unittest.main()
