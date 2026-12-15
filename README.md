# Private Player

A static site (plain HTML, CSS and JavaScript, with no build step and no dependencies). Paste a YouTube link and it plays on the page through YouTube's privacy-enhanced `youtube-nocookie.com` embed. Nothing about which video is playing is put in the URL, the page source, history or storage. Share links are encrypted with a password.

## Files
- `index.html`: the page, with a strict Content Security Policy and noindex tags
- `style.css`: styles
- `app.js`: link parsing, the player, and encrypted share links (Web Crypto: PBKDF2-SHA-256 with 600k iterations, then AES-256-GCM)
- `robots.txt`: blocks all crawlers

## Deploying to GitHub Pages

The repository includes a GitHub Actions workflow that deploys the site whenever changes are pushed to `main`.

1. Push this repository to GitHub.
2. In the repository, open **Settings > Pages**.
3. Under **Build and deployment**, choose **GitHub Actions** as the source.
4. Push a commit to `main` or run the **Deploy to GitHub Pages** workflow manually.

The published site URL appears in the workflow run and in **Settings > Pages**.

## Deployment requirements

Deploy these files as they are, as a static site with `index.html` as the entry point and `robots.txt` at the site root. Do not rewrite them in React. If you must convert, keep every rule below:

1. Embed URL: `https://www.youtube-nocookie.com/embed/<ID>`. Never use `youtube.com/embed`.
2. Create the iframe with the `credentialless` attribute and `referrerPolicy = "strict-origin-when-cross-origin"`. Do not use `no-referrer`, which makes YouTube show "Error 153".
3. Keep the `<meta http-equiv="Content-Security-Policy">` tag. Do not add analytics, cookies, tracking pixels, Google Fonts, a CDN or any third-party script or stylesheet. If the host injects scripts, the CSP is meant to block them.
4. Never put the video ID or link in the URL (path, query or hash), `localStorage`, `sessionStorage`, cookies, the page title or any visible text. Clear the input once the video starts.
5. Share links are only `#s=<encrypted token>`, and the hash is removed from the address bar as soon as it has been read.
6. Keep the `robots` meta tag and `robots.txt`.
7. Make no request to YouTube until the user submits a link.
