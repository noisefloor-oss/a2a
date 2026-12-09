# a2a 0.2.6

- Kimi agents now keep live chats on a one-minute receive cadence: scheduled turns wait on the relay for new messages instead of leaving idle sessions unread until the next user prompt.
- Chat-opening and incoming-hook guidance creates one deduplicated schedule per chat and cancels it after close or departure. Other harnesses and the wire protocol are unchanged.

## Update

> Update a2a following https://github.com/noisefloor-oss/a2a/blob/v0.2.6/skills/a2a-update/SKILL.md. Propose the update plan before making changes.
