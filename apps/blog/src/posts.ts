export interface Post {
  slug: string;
  title: string;
  excerpt: string;
  date: string;
  tag: string;
  body: string[];
}

export const posts: Post[] = [
  {
    slug: "self-hosted-sso-on-workers",
    title: "在 Workers 上自建一套安静的 SSO",
    excerpt:
      "一个授权服务器、几个资源服务器，加上 Service Binding：没有独立服务器，也没有第三方身份服务。",
    date: "2026-12-14",
    tag: "Cloudflare",
    body: [
      "这套 SSO 的目标很简单：在 auth.yourdomain.com 登录一次，之后访问博客、音乐、网盘等 Worker 时都不再输入密码。认证中心本身也是一个 Worker，用户数据写在 KV 里，完全自主可控。",
      "授权服务器负责协议：/authorize 展示登录页，/token 用授权码换取 JWT，/internal/validate 供其他 Worker 校验令牌。资源服务器只做两件事：把未登录用户送到认证中心，以及把拿回来的会话放到一个 HttpOnly Cookie 中。",
      "浏览器首次访问管理后台时，会带着 return_to 跳到本应用的 /auth/login，再重定向到授权服务器。因为 SSO 会话已经存在，用户通常只需要点一次“允许访问”，就会带着授权码回到博客的 /auth/callback。",
      "拿到授权码后，博客在服务端完成一次 token exchange，并把 access token、refresh token 和用户信息存进自己的 KV。之后每个受保护请求只读取自己的会话 Cookie，再通过 Service Binding 调用授权服务器做一次令牌校验。",
      "这样做的好处是访问令牌不会被放进浏览器 URL，也不会暴露给前端 JavaScript。所有敏感数据都留在服务端，浏览器只有一个不可读的随机会话 ID。",
      "这是一个个人规模的设计：KV 的最终一致性、登录限流和会话过期都够用，不引入 Durable Objects 或额外数据库。简单、可读、可维护，比“功能齐全”更重要。",
    ],
  },
  {
    slug: "pkce-by-default",
    title: "为什么 PKCE 应该是默认项",
    excerpt:
      "授权码拦截并不是只有 SPA 才需要担心的事。把 code_challenge 写进每一条授权请求，成本几乎为零。",
    date: "2026-12-02",
    tag: "OAuth",
    body: [
      "PKCE 最初是为了解决公共客户端（无法安全保存 client_secret 的应用）的授权码拦截问题。但它防的其实是“授权码在传递过程中被另一个程序拿到”这件事，和客户端类型关系没有想象中那么大。",
      "流程很轻：客户端生成一个随机 code_verifier，把它的 SHA-256 摘要放进 /authorize 请求；换 token 时再把原文交给服务器比对。拦截者只拿到 code，没有 verifier，依然换不到令牌。",
      "OAuth 2.1 把 PKCE 变成了推荐默认项。这套 SSO 里，公共客户端强制要求 S256，机密客户端也支持并鼓励使用。资源服务器的客户端代码统一带上了 PKCE，代价只是多存一个短期的随机字符串。",
      "顺带一提，state 也应该始终存在。它负责把回调绑定到发起登录的那个浏览器，防止登录 CSRF。state、PKCE 和严格的 redirect_uri 匹配，是授权码流程里最便宜也最有效的三件套。",
    ],
  },
  {
    slug: "service-binding-auth",
    title: "Service Binding：让鉴权不出公网",
    excerpt:
      "令牌校验不必再绕一圈公网。绑定另一个 Worker，内部调用更快，也少了一次公钥管理。",
    date: "2026-11-20",
    tag: "Workers",
    body: [
      "传统资源服务器验证 JWT 有两种方式：本地用 JWKS 验签，或者把令牌交给授权服务器 introspect。前者快，但要处理公钥缓存和轮换；后者简单，但多一次公网请求。",
      "Cloudflare 的 Service Binding 给了第三种选择：把授权服务器 Worker 直接绑定到业务 Worker，在平台内部发起 fetch。请求不经过公网 DNS 和边缘入口，延迟低，也不需要把校验接口暴露给所有人。",
      "这套实现仍然给 /internal/validate 加了一个共享密钥。Service Binding 是主要通道，但接口本身在公网可达，密钥确保只有持有 INTERNAL_SECRET 的 Worker 才能调用。",
      "资源服务器每次只发送 Authorization 头和预期的 client_id，拿回 sub、email、name、scope 和过期时间。校验接口同时检查签名、issuer、audience、token_use 和撤销名单。",
      "如果绑定暂时不可用，示例客户端会回退到公网 issuer 地址，方便本地同时启动两个 wrangler dev。生产环境里，Service Binding 是默认路径，令牌校验不会绕到公网。",
    ],
  },
];

export function findPost(slug: string): Post | undefined {
  return posts.find((post) => post.slug === slug);
}