import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

// Exercise the production form handlers without a DOM dependency. Browser
// integration separately verifies rendering and requests against FastAPI.
const driverKey = '__securechatAuthFormTestDriver';
const moduleUrl = (source) => `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
const hooksUrl = moduleUrl(`
  export function useState(initial) {
    const driver = globalThis.${driverKey};
    const index = driver.cursor++;
    if (!(index in driver.hooks)) driver.hooks[index] = initial;
    return [driver.hooks[index], value => {
      driver.hooks[index] = typeof value === 'function' ? value(driver.hooks[index]) : value;
    }];
  }
  export function useRef(initial) {
    const driver = globalThis.${driverKey};
    const index = driver.cursor++;
    return driver.hooks[index] ??= { current: initial };
  }
`);
const dependenciesUrl = moduleUrl(`
  export default function Control() { return null; }
  export const Link = 'a';
  export function useNavigate() {
    const driver = globalThis.${driverKey};
    return destination => driver.navigations.push(destination);
  }
  export function useToast() {
    const driver = globalThis.${driverKey};
    return { addToast: (...args) => driver.toasts.push(args) };
  }
  export function useAuth() {
    const driver = globalThis.${driverKey};
    return { login: (...args) => driver.sessions.push(args) };
  }
  export const authService = {
    register: data => globalThis.${driverKey}.request(data),
    login: data => globalThis.${driverKey}.request(data),
  };
  export class ApiError extends Error {}
`);
async function loadPage(name) {
  let source = await readFile(new URL(`../src/pages/${name}.tsx`, import.meta.url), 'utf8');
  source = source.replaceAll("from 'react'", `from '${hooksUrl}'`)
    .replaceAll(/from '(?:react-router-dom|@\/[^']+)'/g, `from '${dependenciesUrl}'`);
  const compiled = ts.transpileModule(source, {
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText.replaceAll(/['"]react\/jsx-runtime['"]/g, JSON.stringify(import.meta.resolve('react/jsx-runtime')))
    .replaceAll(/['"]lucide-react['"]/g, JSON.stringify(import.meta.resolve('lucide-react')));
  return (await import(moduleUrl(compiled))).default;
}
const Register = await loadPage('Register');
const Login = await loadPage('Login');
function find(node, predicate) {
  if (!node || typeof node !== 'object') return undefined;
  if (Array.isArray(node)) return node.map(child => find(child, predicate)).find(Boolean);
  if (predicate(node)) return node;
  return find(node.props?.children, predicate);
}
function mount(Page, request = async () => ({})) {
  const driver = { hooks: [], cursor: 0, request, navigations: [], toasts: [], sessions: [] };
  const render = () => {
    globalThis[driverKey] = driver;
    driver.cursor = 0;
    return Page();
  };
  return {
    driver,
    fill(label, value) {
      const input = find(render(), node => node.props?.label === label);
      assert.ok(input, `${label} input exists`);
      input.props.onChange({ target: { value } });
    },
    submit: () => find(render(), node => node.type === 'form').props.onSubmit({ preventDefault() {} }),
    passwordError: () => find(render(), node => node.props?.label === 'Password').props.error,
    render,
  };
}
function registration(password, request) {
  const form = mount(Register, request);
  form.fill('Name', 'Synthetic Tester');
  form.fill('Username', 'synthetic-tester');
  form.fill('Password', password);
  form.fill('Confirm Password', password);
  return form;
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}
test.after(() => { delete globalThis[driverKey]; });

test('registration rejects six and seven characters locally, including Unicode code points', async () => {
  for (const password of ['123456', '1234567', '😀'.repeat(7)]) {
    let calls = 0;
    const form = registration(password, async () => { calls += 1; });
    await form.submit();
    assert.equal(form.passwordError(), 'Password must be at least 8 characters');
    assert.equal(calls, 0);
  }
});

test('registration enforces bcrypt UTF-8 bytes and rejects invalid Unicode without a request', async () => {
  for (const [password, message] of [
    ['a'.repeat(73), 'Password must be at most 72 UTF-8 bytes'],
    ['é'.repeat(37), 'Password must be at most 72 UTF-8 bytes'],
    ['abcdefgh\uD800', 'Password must be valid UTF-8 text'],
  ]) {
    let calls = 0;
    const form = registration(password, async () => { calls += 1; });
    await form.submit();
    assert.equal(form.passwordError(), message);
    assert.equal(calls, 0);
  }
});

test('registration accepts backend password boundaries and sends the unchanged password once', async () => {
  for (const password of ['12345678', 'a'.repeat(72), 'é'.repeat(36), '😀'.repeat(8)]) {
    const bodies = [];
    const form = registration(password, async body => { bodies.push(body); });
    await form.submit();
    assert.equal(form.passwordError(), undefined);
    assert.deepEqual(bodies, [{ name: 'Synthetic Tester', username: 'synthetic-tester', password }]);
    assert.deepEqual(form.driver.navigations, ['/login']);
  }
});

test('registration locks synchronous duplicate submissions and permits retry after a failed request', async () => {
  const pending = deferred();
  let calls = 0;
  const form = registration('valid-password', async () => {
    calls += 1;
    return calls === 1 ? pending.promise : {};
  });
  const handler = find(form.render(), node => node.type === 'form').props.onSubmit;
  const event = { preventDefault() {} };
  const first = handler(event);
  await handler(event);
  assert.equal(calls, 1);
  pending.reject(new Error('Synthetic server failure'));
  await first;
  assert.deepEqual(form.driver.navigations, []);
  await form.submit();
  assert.equal(calls, 2);
  assert.deepEqual(form.driver.navigations, ['/login']);
});

test('login locks synchronous duplicate submissions and permits retry after failure', async () => {
  const pending = deferred();
  let calls = 0;
  const response = { access_token: 'synthetic-token', user_id: 42, username: 'synthetic-tester' };
  const form = mount(Login, async () => { calls += 1; return calls === 1 ? pending.promise : response; });
  form.fill('Username', 'synthetic-tester');
  form.fill('Password', 'valid-password');
  const handler = find(form.render(), node => node.type === 'form').props.onSubmit;
  const first = handler({ preventDefault() {} });
  await handler({ preventDefault() {} });
  assert.equal(calls, 1);
  pending.reject(new Error('Synthetic server failure'));
  await first;
  assert.deepEqual(form.driver.sessions, []);
  await form.submit();
  assert.equal(calls, 2);
  assert.equal(form.driver.sessions.length, 1);
  assert.deepEqual(form.driver.navigations, ['/chats']);
});

test('login preserves whitespace passwords accepted by registration and rejects genuinely empty credentials', async () => {
  const bodies = [];
  const response = { access_token: 'synthetic-token', user_id: 42, username: 'synthetic-tester' };
  const form = mount(Login, async body => { bodies.push(body); return response; });
  form.fill('Username', '  synthetic-tester  ');
  form.fill('Password', '');
  await form.submit();
  assert.equal(bodies.length, 0);
  form.fill('Password', '        ');
  await form.submit();
  assert.deepEqual(bodies, [{ username: 'synthetic-tester', password: '        ' }]);
  assert.equal(form.driver.sessions.length, 1);
});
