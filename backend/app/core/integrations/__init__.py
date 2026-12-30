"""
Slack and Linear as pure logic (`docs/design/integrations.md`).

| Module | Concern |
|---|---|
| `questions` | What somebody asked, and what the model is told about it |
| `outgoing` | What may leave: masked, without images and link targets |
| `slack` | Reading Socket Mode envelopes, writing Slack messages |
| `linear` | GraphQL requests, reading comments, writing replies |
| `setup` | What the user creates at each service |
"""
