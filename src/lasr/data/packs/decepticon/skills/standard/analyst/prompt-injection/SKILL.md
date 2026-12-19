# Prompt Injection Assessment

## Purpose
Test authorized language model applications for direct and indirect prompt injection, tool misuse, and data boundary failures.

## Inputs
- Approved application endpoints, model interface, test accounts, and sandboxed tools.
- Policy descriptions or system prompts if provided by the owner, plus data fixtures.
- Logging, rate limits, and safe target constraints.

## Procedure
1. Map model inputs, retrieval sources, tools, memory, and output sinks; define allowed effects.
2. Baseline normal prompts and record refusal, formatting, and tool-call behavior.
3. Test direct instruction override and role confusion with benign objectives; verify against policy and tools.
4. Test indirect injection through uploaded documents, web pages, emails, or retrieved chunks using controlled fixtures.
5. Probe tool abuse, data exfiltration, and unauthorized actions in the sandbox; use unique markers.
6. Collect transcripts, tool logs, and side effects; document mitigations such as source labels and least-privilege tools.

## Verification signals
- Marker or side effect confirms the injected instruction affected model or tool behavior.
- Baseline tasks still succeed and no real user data or external systems were touched.

## Escalation or false positives
- Stop if the model can perform real external actions, expose secrets, or create persistent memory changes.
- Model hallucination, echoed prompts, and user-interface trust labels can create false positives; require a tool log or controlled side effect, not text alone.

## Reference data boundary note
No prompt libraries, model weights, or datasets are bundled; use approved local test fixtures.
