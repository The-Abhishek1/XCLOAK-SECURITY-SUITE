const controls = document.querySelector('#post-filters');
const product = document.querySelector('#product-filter');
const type = document.querySelector('#type-filter');
const reset = document.querySelector('#reset-filters');
const status = document.querySelector('#filter-status');
const empty = document.querySelector('#no-posts');
const items = [...document.querySelectorAll('.posts [data-product][data-kind]')];
const params = new URLSearchParams(location.search);

product.value = params.get('product') || '';
type.value = params.get('type') || '';
if (product.selectedIndex < 0) product.selectedIndex = 0;
if (type.selectedIndex < 0) type.selectedIndex = 0;
controls.hidden = false;
status.hidden = false;

function showPosts() {
  let count = 0;
  for (const item of items) {
    const matchesProduct = !product.value || item.dataset.product === product.value;
    const matchesType = !type.value || item.dataset.kind === type.value;
    item.hidden = !(matchesProduct && matchesType);
    if (!item.hidden) count += 1;
  }

  status.textContent = `${count} ${count === 1 ? 'article' : 'articles'}`;
  empty.hidden = count !== 0;
  reset.disabled = !(product.value || type.value);
  const url = new URL(location.href);
  for (const [key, value] of [['product', product.value], ['type', type.value]]) {
    if (value) url.searchParams.set(key, value);
    else url.searchParams.delete(key);
  }
  history.replaceState(null, '', url);
}

product.addEventListener('change', showPosts);
type.addEventListener('change', showPosts);
reset.addEventListener('click', () => {
  product.value = '';
  type.value = '';
  product.focus();
  showPosts();
});
showPosts();
