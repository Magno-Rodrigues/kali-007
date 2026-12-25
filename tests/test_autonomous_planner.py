"""Testes do ciclo de planejamento multi-ferramenta."""

import unittest
from unittest.mock import Mock

from agent.planner import AutonomousPlanner


class TestAutonomousPlanner(unittest.TestCase):
    def setUp(self):
        self.audit = Mock()
        self.planner = AutonomousPlanner("Reconhecer o alvo autorizado", self.audit)
        self.plan_id = self.planner.start()

    def test_plan_records_selection_execution_feedback_and_completion(self):
        step = self.planner.select_step(
            "run_security_tool", "op-1", tool="http_head",
            target="192.168.56.102", rationale="Identificar primeiro a resposta HTTP.",
        )
        status = self.planner.complete_step("op-1", {
            "ok": True, "tool": "http_head", "target": "192.168.56.102",
            "return_code": 0,
        })
        self.planner.finish("final_response", model_assessment="Evidência suficiente.")

        self.assertEqual(step, 1)
        self.assertEqual(status, "succeeded")
        events = [call.args[0] for call in self.audit.record.call_args_list]
        self.assertEqual(events, [
            "plan_started", "plan_step_selected",
            "plan_step_completed", "plan_finished",
        ])
        self.audit.record.assert_any_call(
            "plan_step_selected",
            plan_id=self.plan_id,
            step=1,
            function="run_security_tool",
            capability="http_head",
            tool="http_head",
            target="192.168.56.102",
            operation_id="op-1",
            rationale="Identificar primeiro a resposta HTTP.",
            rationale_source="model_untrusted",
        )
        self.audit.record.assert_any_call(
            "plan_finished",
            plan_id=self.plan_id,
            status="final_response",
            step_count=1,
            objective_completion="not_independently_verified",
            model_assessment="Evidência suficiente.",
        )

    def test_switching_capability_after_feedback_records_replanning(self):
        self.planner.select_step("run_security_tool", "op-1", tool="http_head")
        self.planner.complete_step("op-1", {"ok": True, "return_code": 0})
        self.planner.select_step(
            "run_security_tool", "op-2", tool="whatweb",
            rationale="A resposta HTTP confirmou um serviço web; identificar tecnologias.",
        )

        self.audit.record.assert_any_call(
            "plan_replanned",
            plan_id=self.plan_id,
            from_step=1,
            from_capability="http_head",
            from_status="succeeded",
            to_step=2,
            to_capability="whatweb",
            trigger_operation_id="op-1",
            operation_id="op-2",
            rationale="A resposta HTTP confirmou um serviço web; identificar tecnologias.",
        )

    def test_blocked_step_is_not_recorded_as_executed_or_successful(self):
        self.planner.select_step("run_security_tool", "op-1", tool="nmap")
        status = self.planner.complete_step(
            "op-1", {"ok": False, "blocked": True, "error": "policy denied"}
        )
        self.assertEqual(status, "blocked")
        self.audit.record.assert_any_call(
            "plan_step_completed",
            plan_id=self.plan_id,
            step=1,
            function="run_security_tool",
            capability="nmap",
            operation_id="op-1",
            status="blocked",
            observed_result={
                "ok": False, "blocked": True, "error": "policy denied"
            },
        )

    def test_finish_is_idempotent_and_does_not_claim_objective_success(self):
        self.planner.finish("limit_reached")
        self.planner.finish("completed")
        finished = [
            call for call in self.audit.record.call_args_list
            if call.args and call.args[0] == "plan_finished"
        ]
        self.assertEqual(len(finished), 1)
        self.assertEqual(
            finished[0].kwargs["objective_completion"],
            "not_independently_verified",
        )


if __name__ == "__main__":
    unittest.main()
