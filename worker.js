// Cloudflare Workers entry point. It runs the same login and password check
// that Vercel runs from api/login.js and middleware.js.
import login from './api/login.js';
import checkPassword, { config } from './middleware.js';

const protectedPath = new RegExp(`^${config.matcher}$`);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/login') return login(request);

    if (protectedPath.test(url.pathname)) {
      const redirectToLogin = await checkPassword(request);
      if (redirectToLogin) return redirectToLogin;
    }

    if (url.pathname === '/') url.pathname = '/index.html';
    return env.ASSETS.fetch(new Request(url, request));
  },
};
