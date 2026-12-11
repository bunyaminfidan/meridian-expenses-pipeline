// tests/security/access-policy.test.js
// Access-control policy written from the README (who may see what), not read off the code.
const request = require('supertest');
const app = require('../../server'); // the exported app, not a running server

const USERS = { // seeded test accounts from the README, never real credentials
  jdoe:   { username: 'jdoe',   password: 'password1' },  // staff, owns claims 1 and 2
  rsmith: { username: 'rsmith', password: 'letmein' },    // staff, owns claim 3
  achen:  { username: 'achen',  password: 'Summer2026' }, // finance
  admin:  { username: 'admin',  password: 'admin' },      // admin
};

// [who, method, path, expected status] - one row per policy rule. Claim 1 belongs to jdoe.
const MATRIX = [
  ['anon',   'get', '/claim/1',     302], // not signed in -> login (CWE-862)
  ['rsmith', 'get', '/claim/1',     403], // another staff member's claim (CWE-639, WSTG-ATHZ-04)
  ['jdoe',   'get', '/claim/1',     200], // owner
  ['achen',  'get', '/claim/1',     200], // finance may review all claims
  ['anon',   'get', '/admin/users', 403], // admin function (CWE-862, WSTG-ATHZ-02)
  ['jdoe',   'get', '/admin/users', 403], // staff is not admin
  ['admin',  'get', '/admin/users', 200],
  ['jdoe',   'get', '/export',      403], // export is finance/admin only
  ['achen',  'get', '/export',      200],
];

async function agentFor(who) {
  const agent = request.agent(app); // keeps cookies between requests
  if (who !== 'anon') {
    await agent.post('/login').type('form').send(USERS[who]);
  }
  return agent;
}

describe('access-control policy', () => {
  test.each(MATRIX)('%s %s %s -> %i', async (who, method, path, expected) => {
    const agent = await agentFor(who);
    const res = await agent[method](path);
    expect(res.status).toBe(expected);
  });

  test('rsmith never sees the data of jdoe claim 1 (assert on data, not only status)', async () => {
    const agent = await agentFor('rsmith');
    const res = await agent.get('/claim/1');
    expect(res.text).not.toContain('Dublin Coach');
    expect(res.text).not.toContain('Client visit');
  });
});