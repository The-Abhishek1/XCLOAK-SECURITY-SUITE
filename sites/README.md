# XCloak websites

The company, docs, and blog sites deploy separately. Use each site's directory under `sites/` as the Netlify base directory. The company and blog publish static files directly. The docs build runs Pagefind to generate the full-text search assets.

## Preview locally

From the repository root, preview a site with a loopback-only HTTP server.

```sh
python3 -m http.server --bind 127.0.0.1 --directory sites/xcloak.tech 4170
```

Use `sites/blog.xcloak.tech` for the blog. For docs search, generate the index and serve the docs directory.

```sh
cd sites/docs.xcloak.tech
npx --yes pagefind@1.6.0 --site .
python3 -m http.server --bind 127.0.0.1 4171
```

Search indexes the content of pages marked with `data-pagefind-body`. Set the `data-pagefind-filter` product value to match the search page's product menu.

## Security Suite styles

If you change utility classes on `xcloak.tech/security-suite.html`, regenerate its local stylesheet from the repository root with the frontend's installed Tailwind CLI.

```sh
xcloak-platform/frontend/node_modules/.bin/tailwindcss --config sites/security-suite.tailwind.cjs --input sites/security-suite.css --output sites/xcloak.tech/assets/security-suite.css
```

Keep existing public URLs when editing content, including app privacy policies, `app-ads.txt`, and the blog's `rss.xml`. The company site's artwork uses Google Play listing images, product icons, public product screenshots, and a Security Suite development screenshot. For a redesign, check the links, privacy pages, app store buttons, search, and blog filters on desktop and mobile before deployment.
