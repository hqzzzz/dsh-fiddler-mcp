#!/usr/bin/env node
/** Console entry point: `dsh-fiddler-mcp` runs the stdio MCP server. */
import { main } from './server.js';

main().catch((err: unknown) => {
  process.stderr.write(err instanceof Error ? `${err.stack ?? err.message}\n` : `${String(err)}\n`);
  process.exit(1);
});
