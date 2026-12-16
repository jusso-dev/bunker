'use strict';
const { run, validatePostState } = require('./common.cjs');
try {
  if (process.env.STATE_config) {
    if (!process.env.BUNKER_PASSPHRASE) throw new Error('BUNKER_PASSPHRASE is unavailable in post phase');
    const { repo, work, binary } = validatePostState(JSON.parse(process.env.STATE_config));
    run(binary, ['snapshot', '--repo', repo, '--workspace', work]);
    console.log('Bunker end-of-job snapshot completed.');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
