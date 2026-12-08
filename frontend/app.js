// Surpin UI Interactions (Vanilla JS)

let csrfTokenPromise;

function getCsrfToken() {
  if (!csrfTokenPromise) {
    csrfTokenPromise = fetch('/api/csrf', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(async response => {
        if (!response.ok) throw new Error(`CSRF bootstrap failed with status ${response.status}`);
        const payload = await response.json();
        if (typeof payload.token !== 'string' || payload.token.length < 40) {
          throw new Error('CSRF bootstrap returned an invalid token');
        }
        return payload.token;
      });
  }
  return csrfTokenPromise;
}

function setAuthMessage(message) {
  const region = document.getElementById('auth-message');
  if (!region) return;
  region.textContent = message;
  region.hidden = false;
  region.classList.add('info-banner');
}

async function initializeAuthForms() {
  const forms = [...document.querySelectorAll('form[data-auth-form]')];
  if (!forms.length) return;

  const query = new URLSearchParams(window.location.search);
  const registerStep = document.getElementById('register-step');
  const otpStep = document.getElementById('otp-step');
  const registrationTitle = document.getElementById('registration-title');
  if (registerStep && otpStep && query.get('step') === 'verify') {
    registerStep.hidden = true;
    otpStep.hidden = false;
    registrationTitle.textContent = 'Verifikasi email';
  }

  const messages = {
    credentials: 'Email atau kata sandi tidak cocok.',
    rate: 'Terlalu banyak percobaan. Tunggu sebelum mencoba lagi.',
    register: 'Pendaftaran tidak dapat diselesaikan. Periksa data atau gunakan email lain.',
    mail: 'Pengiriman kode belum tersedia. Hubungi pengelola untuk mengatur layanan email.',
    expired: 'Sesi verifikasi berakhir. Silakan mulai pendaftaran kembali.',
    otp: 'Kode OTP tidak cocok atau sudah kedaluwarsa.',
  };
  const error = query.get('error');
  if (error && messages[error]) setAuthMessage(messages[error]);

  forms.forEach(form => form.querySelectorAll('button[type="submit"]').forEach(button => {
    button.disabled = true;
  }));
  try {
    const token = await getCsrfToken();
    forms.forEach(form => {
      const input = form.querySelector('input[name="_csrf"]');
      if (input) input.value = token;
      form.querySelectorAll('button[type="submit"]').forEach(button => {
        button.disabled = false;
      });
    });
  } catch (error) {
    console.error('Authentication form initialization failed:', error);
    setAuthMessage('Layanan keamanan tidak dapat dimuat. Muat ulang halaman sebelum melanjutkan.');
  }
}

function createLogoutForm(admin = false, token = '') {
  const form = document.createElement('form');
  form.method = 'post';
  form.action = '/api/logout';
  form.className = admin ? 'admin-logout-form' : 'logout-form';

  const csrf = document.createElement('input');
  csrf.type = 'hidden';
  csrf.name = '_csrf';
  csrf.value = token;
  form.append(csrf);

  const button = document.createElement('button');
  button.type = 'submit';
  button.className = admin ? 'admin-nav-item admin-logout-button' : 'btn btn-outline btn-sm';
  button.textContent = 'Keluar';
  form.append(button);
  return form;
}

async function initializeLogoutControl() {
  const navActions = document.querySelector('.nav-actions');
  const adminSidebar = document.querySelector('.admin-sidebar');
  if (!navActions && !adminSidebar) return;
  try {
    const response = await fetch('/api/me', { credentials: 'same-origin', headers: { Accept: 'application/json' } });
    if (response.status === 204) return;
    if (!response.ok) throw new Error(`Session lookup failed with status ${response.status}`);
    const token = await getCsrfToken();
    if (navActions) {
      navActions.append(createLogoutForm(false, token));
      return;
    }
    const oldLogout = adminSidebar.querySelector(':scope > a.admin-nav-item');
    oldLogout?.replaceWith(createLogoutForm(true, token));
  } catch (error) {
    console.error('Session controls could not be initialized:', error);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  initializeAuthForms();
  initializeLogoutControl();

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
