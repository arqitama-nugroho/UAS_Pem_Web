// Surpin UI Interactions (Vanilla JS)

document.addEventListener('DOMContentLoaded', () => {
  // 1. Modal Open / Close
  document.querySelectorAll('[data-open-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-open-modal');
      const modal = document.getElementById(targetId);
      if (modal) modal.classList.add('open');
    });
  });

  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      const modal = btn.closest('.modal-backdrop');
      if (modal) modal.classList.remove('open');
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) backdrop.classList.remove('open');
    });
  });

  // 2. Category Chips & Tab Switching
  document.querySelectorAll('.chip-row, .tab-bar').forEach(group => {
    const items = group.querySelectorAll('.chip, .tab-btn');
    items.forEach(item => {
      item.addEventListener('click', () => {
        items.forEach(i => i.classList.remove('active'));
        item.classList.add('active');

        const tabTarget = item.getAttribute('data-tab');
        if (tabTarget) {
          document.querySelectorAll('[data-tab-panel]').forEach(panel => {
            panel.style.display = panel.getAttribute('data-tab-panel') === tabTarget ? 'block' : 'none';
          });
        }
      });
    });
  });

  // 3. Service Detail Thumbnail Switcher
  const mainImg = document.getElementById('galleryMainImg');
  document.querySelectorAll('.gallery-thumbs img').forEach(thumb => {
    thumb.addEventListener('click', () => {
      document.querySelectorAll('.gallery-thumbs img').forEach(t => t.classList.remove('active'));
      thumb.classList.add('active');
      if (mainImg) mainImg.src = thumb.src;
    });
  });

  // 4. Admin Table Row Highlight
  document.querySelectorAll('.data-table tbody tr').forEach(row => {
    row.addEventListener('click', () => {
      document.querySelectorAll('.data-table tbody tr').forEach(r => r.classList.remove('selected'));
      row.classList.add('selected');
    });
  });
});
