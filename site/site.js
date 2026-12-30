// The site works as a set of linked guides without scripting.
const header = document.querySelector('.bar');
const menu = header.querySelector('.menu');
const narrow = matchMedia('(max-width: 1000px)');
function setMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
}
menu.hidden = false;
header.classList.add('menu-ready');
menu.addEventListener('click', () => {
  const open = menu.getAttribute('aria-expanded') !== 'true';
  setMenu(open);
  if (open) header.querySelector('nav a').focus({ preventScroll: true });
});
document.addEventListener('click', event => {
  if (!menu.contains(event.target)) setMenu(false);
});
header.addEventListener('focusout', event => {
  if (event.relatedTarget && !header.contains(event.relatedTarget)) setMenu(false);
});
header.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    setMenu(false);
    menu.focus();
  }
});
narrow.addEventListener('change', () => setMenu(false));

// Fixed samples only. Values and search stay in the document.
const records = [
  { name: 'Design desk', host: 'STUDIO-PC01', age: '6 min ago', disk: 64, memory: [39,48,44,46,63,53,60,56] },
  { name: 'Front desk', host: 'STUDIO-PC02', age: '2 min ago', disk: 68, memory: [54,41,52,38,40,46,40,46] },
  { name: 'Meeting room', host: 'STUDIO-PC03', age: '2 hr ago', disk: 42, memory: [46,40,64,53,61,52,59,59], offline: true },
  { name: 'Print station', host: 'STUDIO-PC04', age: '7 min ago', disk: 91, memory: [26,24,38,43,36,22,31,31] },
  { name: 'Studio laptop', host: 'STUDIO-PC05', age: '3 min ago', disk: 69, memory: [48,51,65,54,71,67,74,70] },
  { name: 'Workshop', host: 'STUDIO-PC06', age: '1 min ago', disk: 35, memory: [17,28,20,26,36,31,35,29] },
];

const fleet = document.querySelector('#fleet');
const search = fleet.querySelector('input');
const filter = fleet.querySelector('select');
const summary = fleet.querySelector('.summary');
const list = fleet.querySelector('#devices');
const rows = records.map(record => {
  const { name, host, disk, age, memory, offline } = record;
  const reading = memory.at(-1);
  const points = memory.map((value, i) => `${i * 10},${23 - value * .26}`).join(' ');
  const row = document.createElement('details');
  row.className = 'device';
  row.name = 'device';
  row.innerHTML = `
    <summary class="columns">
      <span class="machine"><svg aria-hidden="true"><use href="#pc"/></svg>${name}</span>
      <span class="status ${offline ? 'offline' : 'ok'}">${offline ? 'Offline' : 'Online'}</span>
      <span class="meter"><span><b class="sr">Memory </b>${reading}%</span>
        <svg viewBox="0 0 70 24" aria-hidden="true"><polyline points="${points}"/></svg>
      </span>
      <span class="meter"><span class="${disk > 90 ? 'high' : ''}"><b class="sr">Disk usage </b>${disk}%</span>
        <meter aria-hidden="true" max="100" value="${disk}" class="${disk > 90 ? 'high' : ''}"></meter>
      </span>
      <span><b class="sr">Last report </b>${age}</span>
    </summary>
    <p><span>${host} · Windows 11 Pro · Cedar Studio</span>
      Last report ${age} · Memory ${reading}% · Disk ${disk}%.
      ${offline ? 'These readings are from the last connection.' : disk > 90 ? 'Less than 10% of disk space remains.' : ''}
      <a href="#features">Explore device tools</a>
    </p>`;
  list.append(row);
  return row;
});

function filterDevices() {
  const query = search.value.trim().toLowerCase();
  let count = 0;
  records.forEach(({ name, host, disk, offline }, index) => {
    const match = filter.value === 'all' || (filter.value === 'disk' ? disk > 90 :
      filter.value === (offline ? 'offline' : 'online'));
    const show = match && (name + ' ' + host).toLowerCase().includes(query);
    rows[index].hidden = !show;
    if (show) count++;
  });
  summary.textContent = count ? `Showing ${count} of ${records.length} devices` :
    'No matching devices. Clear the search or try another filter.';
}
search.addEventListener('input', filterDevices);
filter.addEventListener('change', filterDevices);
filterDevices();

const demo = document.querySelector('.demo');
const preview = document.querySelector('#preview');
const tabs = [...demo.querySelectorAll('[role=tab]')];
function selectTab(active) {
  for (const tab of tabs) {
    const selected = tab === active;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    document.getElementById(tab.getAttribute('aria-controls')).hidden = !selected;
  }
  active.focus({ preventScroll: true });
}
tabs.forEach((tab, index) => {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', event => {
    const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    selectTab(tabs[(next + tabs.length) % tabs.length]);
  });
});

// Move the same preview into a dialog so filters and expanded rows survive.
const wide = document.querySelector('#wide');
const enlarge = document.querySelector('#enlarge');
function resizeDemo(expanded) {
  const label = expanded ? 'Close expanded demo' : 'Expand demo';
  enlarge.setAttribute('aria-label', label);
  enlarge.title = label;
  enlarge.querySelector('use').setAttribute('href', expanded ? '#close' : '#expand');
  (expanded ? wide : preview).append(demo);
}
function collapse(restoreFocus = true) {
  wide.close();
  resizeDemo(false);
  if (restoreFocus) enlarge.focus({ preventScroll: true });
}
enlarge.addEventListener('click', () => {
  if (wide.open) return collapse();
  resizeDemo(true);
  wide.showModal();
  enlarge.focus();
});
wide.addEventListener('cancel', event => {
  event.preventDefault();
  collapse();
});
wide.addEventListener('click', event => {
  if (event.target.closest('a')) collapse(false);
  else if (event.target === wide) collapse();
});
preview.hidden = false;

// Keep the direct links available for opening and saving the full release captures.
const gallery = document.querySelector('#gallery');
const captures = [...document.querySelectorAll('figure')];
let slide = 0;
function showSlide(index) {
  slide = (index + captures.length) % captures.length;
  const figure = captures[slide];
  const image = gallery.querySelector('img');
  const original = figure.querySelector('img');
  image.src = original.src;
  image.alt = original.alt;
  image.hidden = false;
  gallery.querySelector('a').href = original.src;
  gallery.querySelector('h2').textContent = figure.querySelector('figcaption').firstChild.textContent;
}
captures.forEach((figure, i) => {
  figure.addEventListener('click', event => {
    if (!event.target.closest('a') || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    showSlide(i);
    gallery.showModal();
  });
});
gallery.addEventListener('click', event => {
  const step = event.target.closest('[data-step]');
  if (step) showSlide(slide + Number(step.dataset.step));
  if (event.target === gallery) gallery.close();
});
gallery.addEventListener('keydown', event => {
  if (event.key === 'ArrowRight') showSlide(slide + 1);
  if (event.key === 'ArrowLeft') showSlide(slide - 1);
});
