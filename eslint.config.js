// eslint.config.js
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  pluginSecurity.configs.recommended,
  {
    rules: {
      'security/detect-child-process': 'error',
      'security/detect-non-literal-fs-filename': 'error',
      'security/detect-eval-with-expression': 'error',
      'security/detect-object-injection': 'warn', // measured: 2/2 hits were false positives
    },
  },
  {
    // Accepted risk: seed.js is a developer-only script. Its fs paths come from __dirname
    // or APP_DB, never from user input. Measured on run 1 (11 Dec 2026): 4/4 findings were
    // false positives. Owner: project maintainer. Review date: 11 March 2027.
    files: ['seed.js'],
    rules: { 'security/detect-non-literal-fs-filename': 'off' },
  },
];