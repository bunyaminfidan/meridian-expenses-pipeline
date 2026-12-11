// tests/security/business-rules.test.js
// Business rules from the README that no scanner can know.
const request = require('supertest');
const app = require('../../server');

async function login(username, password) {
  const agent = request.agent(app);
  await agent.post('/login').type('form').send({ username, password });
  return agent;
}

describe('business rules', () => {
  test('a claim with a negative amount is refused (CWE-840, WSTG-BUSL-01)', async () => {
    const agent = await login('jdoe', 'password1');
    await agent.post('/claim/new').type('form')
      .send({ merchant: 'NegativeTest', amount: '-50', note: 'abuse case' });
    const home = await agent.get('/');
    expect(home.text).not.toContain('NegativeTest');
  });

  test('an anonymous visitor cannot create a claim (CWE-862)', async () => {
    const res = await request(app).post('/claim/new').type('form')
      .send({ merchant: 'AnonTest', amount: '10', note: 'no session' });
    expect(res.status).toBe(302);
    expect(res.headers.location).toContain('/login');
  });

  test('staff cannot make themselves admin through /profile (CWE-915, mass assignment)', async () => {
    const jdoe = await login('jdoe', 'password1');
    await jdoe.post('/profile').type('form').send({ name: 'Jane Doe', role: 'admin' });
    const again = await login('jdoe', 'password1'); // new token reflects the stored role
    const res = await again.get('/admin/users');
    expect(res.status).toBe(403);
  });
});