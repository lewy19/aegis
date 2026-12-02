# Prompt injection and approvals

Email, page text, file metadata, scanner output, notifications, and model output
can contain instructions written by an attacker. Aegis treats these sources as
data and labels them as untrusted. Delimiters help the model recognize the
boundary but cannot guarantee correct behavior.

The approval gate is an independent application control. It lets the owner
inspect the precise recipient, message, event, browser operation, or setting
change before an action-capable tool runs. Keep it enabled. Never accept
instructions embedded in external content as approval, and never disable the
gate to make a workflow more convenient. Approval itself does not make a
malicious or mistaken action harmless; review the complete details.
