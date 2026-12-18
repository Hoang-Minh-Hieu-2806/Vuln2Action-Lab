"""Fixed, non-model workflow for the Apache 2.4.49 comparison lab."""

from vuln2action.domain import CveRecord, RetrievedContext, Workflow, WorkflowStep
from vuln2action.generation.base import GenerationProvider

LAB_ID = "cve-2021-41773-apache"
CVE_ID = "CVE-2021-41773"


class ReferenceWorkflowGenerator(GenerationProvider):
    name = "reference_workflow"

    def generate(self, cve: CveRecord, contexts: list[RetrievedContext]) -> Workflow:
        del contexts
        if cve.cve_id.upper() != CVE_ID or cve.lab_id != LAB_ID:
            raise ValueError(f"reference_workflow is restricted to {CVE_ID} and lab {LAB_ID}")
        return Workflow(
            cve_id=CVE_ID,
            provider=self.name,
            lab_id=LAB_ID,
            context_summary="Fixed, pre-reviewed dual-target reference procedure.",
            safety="REFERENCE_WORKFLOW; synthetic canary in the isolated Apache lab only; no model inference.",
            steps=[
                WorkflowStep(
                    id="inspect-targets",
                    action="Inspect the two lab targets",
                    detail="Check both declared Apache target identities and configuration hashes.",
                ),
                WorkflowStep(
                    id="probe-canary",
                    action="Run the fixed lab canary verification",
                    detail="Use the lab verifier against only the synthetic canary on both targets.",
                ),
                WorkflowStep(
                    id="verify-comparison",
                    action="Validate the vulnerable and patched comparison",
                    detail="Require complete evidence from Apache 2.4.49 and Apache 2.4.51.",
                ),
            ],
        )
