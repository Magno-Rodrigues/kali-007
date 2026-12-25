"""Estado e trilha de auditoria do planejamento multi-ferramenta.

O planejador acompanha decisões do modelo e resultados observados. Ele não
autoriza operações, não constrói comandos e não substitui a política local.
"""

from uuid import uuid4


class AutonomousPlanner:
    """Correlaciona seleção, execução, feedback e replanejamento de uma solicitação."""

    def __init__(self, goal: str, audit):
        self.plan_id = str(uuid4())
        self.goal = goal
        self.audit = audit
        self.steps = []
        self._last_step = None
        self._finished = False

    def start(self) -> str:
        """Registra o objetivo e inicia a trilha do plano."""
        self.audit.record(
            "plan_started",
            plan_id=self.plan_id,
            goal=self.goal,
            planning_mode="model_directed_iterative",
        )
        return self.plan_id

    def select_step(
        self,
        function: str,
        operation_id: str,
        tool: str | None = None,
        target: str | None = None,
        rationale: str | None = None,
    ) -> int:
        """Registra uma capacidade selecionada pelo modelo para a próxima etapa."""
        capability = tool or function
        step_number = len(self.steps) + 1
        previous = self._last_step
        if previous is not None and previous["capability"] != capability:
            self.audit.record(
                "plan_replanned",
                plan_id=self.plan_id,
                from_step=previous["step"],
                from_capability=previous["capability"],
                from_status=previous["status"],
                to_step=step_number,
                to_capability=capability,
                trigger_operation_id=previous["operation_id"],
                operation_id=operation_id,
                rationale=(rationale or "").strip()[:1000] or None,
            )
        step = {
            "step": step_number,
            "function": function,
            "capability": capability,
            "tool": tool,
            "target": target,
            "operation_id": operation_id,
            "status": "selected",
        }
        self.steps.append(step)
        self.audit.record(
            "plan_step_selected",
            plan_id=self.plan_id,
            step=step_number,
            function=function,
            capability=capability,
            tool=tool,
            target=target,
            operation_id=operation_id,
            rationale=(rationale or "").strip()[:1000] or None,
            rationale_source="model_untrusted",
        )
        return step_number

    def complete_step(self, operation_id: str, result: dict) -> str:
        """Classifica o resultado efetivamente observado, sem inferir efeitos."""
        step = next(
            (item for item in reversed(self.steps)
             if item["operation_id"] == operation_id),
            None,
        )
        if step is None:
            return "untracked"
        if result.get("blocked"):
            status = "blocked"
        elif result.get("error"):
            status = "failed"
        elif result.get("partial") or not result.get("ok", False):
            status = "partial"
        else:
            status = "succeeded"
        step["status"] = status
        summary = {
            key: result.get(key)
            for key in ("ok", "blocked", "partial", "tool", "target",
                        "return_code", "timed_out", "error")
            if key in result
        }
        self.audit.record(
            "plan_step_completed",
            plan_id=self.plan_id,
            step=step["step"],
            function=step["function"],
            capability=step["capability"],
            operation_id=operation_id,
            status=status,
            observed_result=summary,
        )
        self._last_step = step
        return status

    def finish(self, status: str, **details) -> None:
        """Fecha a trilha sem declarar sucesso do objetivo sem evidência."""
        if self._finished:
            return
        self._finished = True
        self.audit.record(
            "plan_finished",
            plan_id=self.plan_id,
            status=status,
            step_count=len(self.steps),
            objective_completion="not_independently_verified",
            **details,
        )
