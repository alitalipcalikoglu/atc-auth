// PM2 process file for this service. CommonJS on purpose: PM2 loads config files with require().
//   pm2 start ecosystem.config.cjs
//   pm2 save && pm2 startup     # persist across reboots
// Environment comes from ./.env via Node's --env-file, so secrets never sit in this file.
const path = require('node:path');

module.exports = {
  apps: [
    {
      name: 'atc-auth',
      cwd: __dirname,
      script: 'src/index.js',
      node_args: ['--disable-warning=ExperimentalWarning', `--env-file=${path.join(__dirname, '.env')}`],
      exec_mode: 'fork',
      instances: 1,             // one process per SQLite file
      autorestart: true,
      exp_backoff_restart_delay: 200,
      max_restarts: 20,
      max_memory_restart: '300M',
      wait_ready: true,         // process.send('ready') after listen()
      listen_timeout: 10000,
      // SIGTERM → maintenance stop → finish in-flight requests → publisher → audit drain → close. Must exceed the
      // service's own force-exit (Config.forceExitMs = NOTIFY_TIMEOUT_MS + PASSWORD_BREACH_TIMEOUT_MS + AUDIT_DRAIN_MS
      // + 5000 margin = 5000 + 2000 + 5000 + 5000 = 17 000 ms with the default .env); raise it when you raise those.
      kill_timeout: 20000,
      merge_logs: true,
      env: { NODE_ENV: 'production' },
    },
  ],
};
