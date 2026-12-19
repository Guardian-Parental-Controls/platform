const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const scriptPath = path.join(__dirname, '..', 'extension', 'ai_utils.js');
const sandbox = { URL };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), sandbox);

const {
    guardianIsGoogleHostname,
    guardianIsGoogleAiModeUrl,
    guardianMatchAiDomain,
    guardianGetAiDomainFromUrl,
} = sandbox;

assert.strictEqual(guardianIsGoogleHostname('google.com'), true);
assert.strictEqual(guardianIsGoogleHostname('www.google.co.uk'), true);
assert.strictEqual(guardianIsGoogleHostname('google.127.0.0.1.nip.io'), true);
assert.strictEqual(guardianIsGoogleHostname('google.com.evil.com'), false);
assert.strictEqual(guardianIsGoogleHostname('notgoogle.com'), false);

assert.strictEqual(guardianIsGoogleAiModeUrl('https://www.google.com/search?q=test&udm=50'), true);
assert.strictEqual(guardianIsGoogleAiModeUrl('https://google.co.uk/aimode'), true);
assert.strictEqual(guardianIsGoogleAiModeUrl('https://www.google.com/search?q=test'), false);
assert.strictEqual(guardianIsGoogleAiModeUrl('https://google.com.evil.com/search?udm=50'), false);

assert.strictEqual(guardianMatchAiDomain('chatgpt.com'), 'chatgpt.com');
assert.strictEqual(guardianMatchAiDomain('chat.chatgpt.com'), 'chatgpt.com');
assert.strictEqual(guardianMatchAiDomain('notchatgpt.com'), null);
assert.strictEqual(guardianMatchAiDomain('deepseek.com'), 'deepseek.com');
assert.strictEqual(guardianMatchAiDomain('grok.com'), 'grok.com');
assert.strictEqual(guardianMatchAiDomain('claude.ai'), 'claude.ai');
assert.strictEqual(guardianMatchAiDomain('example.com'), null);

assert.strictEqual(guardianGetAiDomainFromUrl('https://chatgpt.com/c/123'), 'chatgpt.com');
assert.strictEqual(guardianGetAiDomainFromUrl('https://www.google.com/search?udm=50&q=hi'), 'google.com');
assert.strictEqual(guardianGetAiDomainFromUrl('https://www.google.com/search?q=hi'), null);
assert.strictEqual(guardianGetAiDomainFromUrl('https://www.bing.com/chat?q=hi'), 'bing.com');
assert.strictEqual(guardianGetAiDomainFromUrl('https://www.bing.com/search?q=hi'), null);
assert.strictEqual(guardianGetAiDomainFromUrl('https://duckduckgo.com/?q=hi&ia=chat'), 'duckduckgo.com');
assert.strictEqual(guardianGetAiDomainFromUrl('https://duckduckgo.com/?q=hi'), null);

console.log('All AI utils tests passed');
