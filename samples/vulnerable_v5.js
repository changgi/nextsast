// vulnerable_v5.js — NextSAST v5.0 JS/Node 취약 샘플
// GraphQL · Agent Runner · No-Code · MCP 패턴

const { ApolloServer, gql } = require('apollo-server');
const { buildSchema } = require('graphql');
const cors = require('cors');
const express = require('express');
const stripe = require('stripe')('sk_live_FAKESTRIPE1234567890abcdefgh');

// ────────────────────────────────────────
// GraphQL 보안 이슈 (Agent-8)
// ────────────────────────────────────────
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspectionQuery: true,   // GRAPHQL-INTROSPECT: 프로덕션 노출
  graphiql: true,              // GRAPHQL-GRAPHIQL-PROD
  // depthLimit 없음           → GRAPHQL-DEPTH-UNLIMIT
});

// GraphQL 쿼리 입력 미검증
app.post('/graphql', (req, res) => {
  const query = req.body.query;   // GRAPHQL-BODY-UNVALIDATED
  executeQuery(query);
});

const typeDefs = gql`
  type User {
    id: ID!
    name: String
    password: String   @deprecated(reason: "")  # GRAPHQL-EMPTY-DEPRECATED
  }
`;


// ────────────────────────────────────────
// MCP API 오케스트레이션 보안 (Agent-8)
// ────────────────────────────────────────
const mcpConfig = {
  mcp_servers: [
    { name: "filesystem", allowedTools: ["*"] }  // MCP-OVER-PERMISSION
  ],
  MCP_SECRET: "mysecretkey12345",  // MCP-SECRET-HARDCODE
  tools: []                        // MCP-API-AUDIT-MISSING
};

// MCP 인증 없이 호출
const mcp_server = { auth: false };  // MCP-UNAUTH-CALL


// ────────────────────────────────────────
// Agent Runner 배포 보안 게이트 (Agent-8)
// ────────────────────────────────────────
async function deployWithClaude() {
  // Agent Runner 배포 보안 게이트 없음
  const agent_runner = { deploy: true, preview: false };
  await netlify.agent.prod.deploy({   // AGENT-RUNNER-NO-GATE
    bypassPreview: true,              // AGENT-RUNNER-SKIP-PREVIEW
    agentPermissions: { scope: "*" } // AGENT-RUNNER-EXCESS-SCOPE
  });

  // Human-in-the-loop 없이 Claude Code 직접 배포
  await claude.code.deploy({ production: true }); // AGENT-RUNNER-NO-REVIEW
}


// ────────────────────────────────────────
// SaaS 연동 보안 (Agent-8)
// ────────────────────────────────────────
const app = express();

// CORS 와일드카드
app.use(cors({ origin: '*' }));   // NOCODE-CORS-WILDCARD

// Stripe Webhook 서명 미검증
app.post('/webhook/stripe', (req, res) => {
  const event = req.body;   // SAAS-STRIPE-WEBHOOK-UNVERIFIED
  if (event.type === 'payment_intent.succeeded') {
    fulfillOrder(event.data.object);
  }
});

// OAuth state 없음
app.get('/oauth/callback', (req, res) => {
  const code = req.query.code;
  const tokenUrl = `https://api.example.com/token?response_type=code&code=${code}`;
  // SAAS-OAUTH-NO-STATE: state 검증 없음
  fetch(tokenUrl).then(r => r.json()).then(processToken);
});

// SSO 시크릿 하드코딩
const okta = {
  clientSecret: "myOktaClientSecret123456"  // SAAS-SSO-SECRET-EXPOSE
};

// JWT 약한 시크릿
const token = jwt.verify(req.headers.token, 'secret');  // SAAS-SSO-WEAK-SECRET


// ────────────────────────────────────────
// No-Code 플랫폼 보안 (Agent-8)
// ────────────────────────────────────────
// Lovable 생성 코드
const supabase = createClient(url, anonKey);  // NOCODE-LOVABLE-ANON-KEY

// 클라이언트 API 키 노출
const OPENAI_KEY = "sk-abc123FAKEOPENAIKEY1234567890";  // VIBE-APIKEY-CLIENT
const NEXT_PUBLIC_API_KEY = "nextsast_secret_key_2025";  // NOCODE-ENV-PUBLIC-SECRET

// LLM 출력 직접 실행
const llmResponse = await openai.chat.completions.create({ model: "gpt-4" });
eval(llmResponse.choices[0].message.content);  // AI-LLM02-INSECURE-OUTPUT


// ────────────────────────────────────────
// Reliability Guard (Agent-8)
// ────────────────────────────────────────
// Circuit Breaker 없음
async function callPaymentService(data) {
  // RELIABILITY-NO-CIRCUIT-BREAKER
  const timeout = undefined;   // RELIABILITY-NO-TIMEOUT
  return fetch('/payment', { body: JSON.stringify(data) });
}

// 무한 재시도
async function retryForever(fn) {
  while (true) {   // RELIABILITY-INFINITE-RETRY
    try { return await fn(); }
    catch(e) { continue; }
  }
}
