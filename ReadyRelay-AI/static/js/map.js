(() => {
  if (!window.L) return;
  const root = document.querySelector('.rr-map');
  if (!root) return;
  const el = id => document.getElementById('rr-' + id);
  const info = el('info');
  const count = el('count');
  const map = L.map(el('canvas'), {
    minZoom: 0, maxZoom: 18, scrollWheelZoom: false,
    maxBounds: [[-85.05, -180], [85.05, 180]], maxBoundsViscosity: 1
  });
  const world = () => map.fitBounds([[-70,-180],[78,180]]);
  if (el('world')) {
    world();
    el('world').onclick = world;
  }
  info.textContent = '';
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    noWrap: true, maxZoom: 18,
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap contributors</a>'
  }).on('tileerror', () => {
    el('tiles').textContent = 'Some map tiles could not load. Check your connection.';
  }).addTo(map);
  new ResizeObserver(() => map.invalidateSize()).observe(el('canvas'));

  if (el('preview')) {
    const [lat, lng, severity] = JSON.parse(el('preview').textContent);
    const recenter = () => map.setView([lat, lng], 14);
    recenter();
    el('recenter').onclick = recenter;
    L.circle([lat, lng], {radius:800, color:'#345ad3', weight:1, fillOpacity:0.09}).addTo(map);
    marker([lat, lng], severity + ' priority · approximate pin', severity).addTo(map);
    return;
  }
  const rounded = n => Number(n.toFixed(2));
  el('locate').onclick = () => {
    const failed = () => info.textContent = 'Location unavailable. Use HTTPS or localhost, allow access, or zoom manually.';
    if (!navigator.geolocation) return failed();
    info.textContent = 'Finding your area…';
    navigator.geolocation.getCurrentPosition(({coords}) => {
      map.setView([rounded(coords.latitude), rounded(coords.longitude)], 12);
      info.textContent = el('clear') ? 'Tap the map to place a pin.' : 'Showing your area.';
    }, failed, {timeout: 10000});
  };

  function marker(point, label, colour) {
    const icon = L.divIcon({className:'rr-dot rr-' + colour, iconSize:[18,18]});
    return L.marker(point, {icon, title:label, alt:label});
  }

  if (el('clear')) {
    const lat = root.querySelector('[name=latitude]');
    const lng = root.querySelector('[name=longitude]');
    let pin;
    function place({lat:y, lng:x}) {
      if (!(Math.abs(y) <= 85.05 && Math.abs(x) <= 180)) return;
      if (pin) pin.remove();
      lat.value = y.toFixed(2);
      lng.value = x.toFixed(2);
      pin = marker([+lat.value, +lng.value], 'Approximate incident location', 'selected').addTo(map);
      count.textContent = 'Approximate pin · ' + lat.value + ', ' + lng.value;
      info.textContent = '';
    }
    if (lat.value && lng.value) {
      place({lat:+lat.value, lng:+lng.value});
      if (pin) map.setView(pin.getLatLng(), 11);
    }
    map.on('click', e => place(e.latlng));
    el('clear').onclick = () => {
      if (pin) pin.remove();
      lat.value = lng.value = count.textContent = info.textContent = '';
    };
    return;
  }

  const data = JSON.parse(el('pins').textContent);
  const filters = [...root.querySelectorAll('select')];
  const group = L.markerClusterGroup ? L.markerClusterGroup({
    showCoverageOnHover:false, maxClusterRadius:44,
    iconCreateFunction: cluster => L.divIcon({
      className:'rr-cluster', html:String(cluster.getChildCount()), iconSize:[36,36]
    })
  }) : L.featureGroup();
  group.addTo(map);
  function render() {
    group.clearLayers();
    const matches = data.filter(p => filters.every(f => !f.value || p[f.dataset.field] === f.value));
    for (const p of matches) {
      const label = [p.category, p.severity, p.status].join(' · ');
      const box = document.createElement('div');
      const link = document.createElement('a');
      link.href = p.url;
      link.textContent = 'View report →';
      box.append(label, document.createElement('br'), link);
      marker(p, label, p.severity).bindPopup(box).addTo(group);
    }
    count.textContent = data.length ? matches.length + ' of ' + data.length + ' pinned reports · Approximate locations' :
      'No pinned reports yet. Add a pin when creating or editing a report.';
    el('fit').disabled = !matches.length;
  }
  el('fit').onclick = () => map.fitBounds(group.getBounds(), {maxZoom:12, padding:[30,30]});
  filters.forEach(f => f.onchange = render);
  render();
})();
