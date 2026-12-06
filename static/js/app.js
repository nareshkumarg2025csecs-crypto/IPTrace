"use strict";

(() => {
  const resultMap = document.getElementById("result-map");
  if (resultMap && window.L) {
    const lat = Number(resultMap.dataset.lat);
    const lng = Number(resultMap.dataset.lng);
    const map = L.map(resultMap, { scrollWheelZoom: false }).setView([lat, lng], 6);
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
    }).addTo(map);
    L.marker([lat, lng]).addTo(map).bindPopup("Approximate IP-derived location").openPopup();
  }

  const adminMap = document.getElementById("admin-map");
  if (adminMap && window.L) {
    const points = JSON.parse(adminMap.dataset.points || "[]");
    const map = L.map(adminMap, { scrollWheelZoom: false }).setView([20, 0], 2);
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
    }).addTo(map);
    const bounds = [];
    points.forEach((point) => {
      if (!Number.isFinite(point.lat) || !Number.isFinite(point.lng)) return;
      const marker = L.marker([point.lat, point.lng]).addTo(map);
      const content = [point.city, point.country, point.isp, "Approximate IP-derived estimate"]
        .map((part) => String(part || "Unknown").replace(/[&<>"']/g, (char) => ({
          "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
        })[char]))
        .join("<br>");
      marker.bindPopup(content);
      bounds.push([point.lat, point.lng]);
    });
    if (bounds.length) map.fitBounds(bounds, { padding: [24, 24], maxZoom: 8 });
  }
})();
