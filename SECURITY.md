# Security policy

arsenal-mcp hands a shell to whoever can start it. That is intended. Reports about that are
not vulnerabilities.

What we do want to hear about:
- ways for someone who **cannot** start the server to reach it or run commands through it;
- processes that survive a timeout, cancel or session end;
- MCP protocol data leaking into child processes, or child output corrupting the protocol stream;
- audit log entries that can be forged or silently skipped.

Report privately through GitHub: **Security → Report a vulnerability** on this repository.
Please don't open public issues for these.
