const form = document.querySelector('#doc-search');
const input = document.querySelector('#query');
const product = document.querySelector('#product');
const status = document.querySelector('#search-status');
const results = document.querySelector('#search-results');
const params = new URLSearchParams(location.search);
let latestSearch = 0;
let engine;

input.value = (params.get('q') || '').slice(0, input.maxLength);
product.value = params.get('product') || '';
if (product.selectedIndex < 0) product.selectedIndex = 0;

function loadSearch() {
  if (!engine) {
    engine = import('/pagefind/pagefind.js').catch((error) => {
      engine = undefined;
      throw error;
    });
  }
  return engine;
}

function resultCard(data) {
  const item = document.createElement('li');
  item.className = 'card';

  const heading = document.createElement('h2');
  const link = document.createElement('a');
  const url = new URL(data.url, location.href);
  link.href = url.origin === location.origin ? url.href : '/';
  link.textContent = data.meta.title || 'Documentation';
  heading.append(link);

  const text = document.createElement('p');
  text.textContent = new DOMParser().parseFromString(data.excerpt || '', 'text/html').body.textContent;
  item.append(heading, text);
  return item;
}

async function search() {
  const request = ++latestSearch;
  const query = input.value.trim();
  const filters = product.value ? { product: product.value } : {};
  const url = new URL(location.href);
  for (const [key, value] of [['q', query], ['product', product.value]]) {
    if (value) url.searchParams.set(key, value);
    else url.searchParams.delete(key);
  }
  history.replaceState(null, '', url);
  results.replaceChildren();

  if (!query) {
    status.textContent = 'Enter a task, keyword, or error message.';
    return;
  }
  status.textContent = 'Searching documentation…';

  try {
    const pagefind = await loadSearch();
    const match = await pagefind.search(query, { filters });
    const entries = await Promise.all(match.results.slice(0, 12).map((result) => result.data()));
    if (request !== latestSearch) return;
    results.replaceChildren(...entries.map(resultCard));
    if (match.results.length === 0) {
      status.textContent = 'No results. Try a shorter phrase or choose All products.';
    } else if (entries.length < match.results.length) {
      status.textContent = `Showing the first ${entries.length} of ${match.results.length} results.`;
    } else {
      status.textContent = `${entries.length} ${entries.length === 1 ? 'result' : 'results'}.`;
    }
  } catch {
    if (request !== latestSearch) return;
    status.textContent = 'Search is temporarily unavailable. You can still browse all guides by product.';
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  search();
});
product.addEventListener('change', search);
if (input.value) search();
