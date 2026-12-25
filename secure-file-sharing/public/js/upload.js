'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'upload',
    pageTitle: 'Encrypt & Upload File'
  });
  if (!user) return;

  const limits = CV.getLimits();
  document.getElementById('upload-max-size').textContent = `${limits.maxFileSizeMb} MB`;
  if (limits.allowedExtensions && limits.allowedExtensions.length) {
    document.getElementById('allowed-ext-list').textContent = limits.allowedExtensions.join('  ');
  }

  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('file-input');
  const selectedBox = document.getElementById('selected-file-box');
  const selectedName = document.getElementById('selected-file-name');
  const selectedSize = document.getElementById('selected-file-size');
  const selectedIcon = document.getElementById('selected-file-icon');
  const clearBtn = document.getElementById('clear-file-btn');
  const uploadBtn = document.getElementById('upload-submit-btn');
  const progressCard = document.getElementById('upload-progress-card');
  const progressBar = document.getElementById('upload-progress-bar');
  const progressPct = document.getElementById('upload-progress-pct');
  const resultCard = document.getElementById('upload-result-card');
  const errorBox = document.getElementById('upload-error');

  let chosenFile = null;

  function setStage(stageId, state) {
    const el = document.getElementById(stageId);
    if (!el) return;
    el.classList.remove('active', 'done');
    const icon = el.querySelector('i');
    if (state === 'active') {
      el.classList.add('active');
      if (icon) icon.className = 'bi bi-arrow-repeat text-info-cv';
    } else if (state === 'done') {
      el.classList.add('done');
      if (icon) icon.className = 'bi bi-check-circle-fill text-emerald';
    } else {
      if (icon) icon.className = 'bi bi-circle text-muted';
    }
  }

  function resetStages() {
    ['stage-validate', 'stage-aes', 'stage-rsa', 'stage-store'].forEach((id) => setStage(id, 'idle'));
    progressBar.style.width = '0%';
    progressPct.textContent = '0%';
  }

  function selectFile(file) {
    errorBox.classList.add('d-none');
    resultCard.classList.add('d-none');
    if (!file) {
      chosenFile = null;
      selectedBox.classList.add('d-none');
      uploadBtn.disabled = true;
      return;
    }
    const maxBytes = limits.maxFileSizeMb * 1024 * 1024;
    if (file.size === 0) {
      errorBox.textContent = 'Empty files (0 bytes) cannot be uploaded.';
      errorBox.classList.remove('d-none');
      return;
    }
    if (file.size > maxBytes) {
      errorBox.textContent = `File size (${CV.formatBytes(file.size)}) exceeds the ${limits.maxFileSizeMb} MB limit.`;
      errorBox.classList.remove('d-none');
      return;
    }

    chosenFile = file;
    selectedName.textContent = file.name;
    selectedSize.textContent = `${CV.formatBytes(file.size)} • ${file.type || 'Binary stream'}`;
    selectedIcon.className = `bi ${CV.getFileIcon(file.name)} fs-2 text-emerald`;
    selectedBox.classList.remove('d-none');
    uploadBtn.disabled = false;
  }

  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      selectFile(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) selectFile(fileInput.files[0]);
  });

  clearBtn.addEventListener('click', () => {
    fileInput.value = '';
    selectFile(null);
    progressCard.classList.add('d-none');
  });

  uploadBtn.addEventListener('click', () => {
    if (!chosenFile) return;

    errorBox.classList.add('d-none');
    resultCard.classList.add('d-none');
    progressCard.classList.remove('d-none');
    resetStages();
    setStage('stage-validate', 'active');
    uploadBtn.disabled = true;
    uploadBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Encrypting &amp; Uploading...';

    const formData = new FormData();
    formData.append('file', chosenFile);

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/files/upload', true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('X-CSRF-Token', CV.getCsrfToken() || '');

    xhr.upload.addEventListener('progress', (e) => {
      if (e.lengthComputable) {
        const pct = Math.min(92, Math.round((e.loaded / e.total) * 100));
        progressBar.style.width = `${pct}%`;
        progressPct.textContent = `${pct}%`;
        if (pct >= 40) {
          setStage('stage-validate', 'done');
          setStage('stage-aes', 'active');
        }
        if (pct >= 75) {
          setStage('stage-aes', 'done');
          setStage('stage-rsa', 'active');
        }
      }
    });

    xhr.addEventListener('load', () => {
      let data = {};
      try { data = JSON.parse(xhr.responseText); } catch {}

      if (xhr.status >= 200 && xhr.status < 300) {
        setStage('stage-validate', 'done');
        setStage('stage-aes', 'done');
        setStage('stage-rsa', 'done');
        setStage('stage-store', 'done');
        progressBar.style.width = '100%';
        progressPct.textContent = '100%';

        const f = data.file;
        document.getElementById('res-filename').textContent = f.originalFilename;
        document.getElementById('res-file-id').textContent = f.id;
        document.getElementById('res-sizes').textContent = `${CV.formatBytes(f.fileSize)} → ${CV.formatBytes(f.encryptedSize)} encrypted`;
        document.getElementById('res-sha256').textContent = f.sha256Hash;
        document.getElementById('res-share-link').href = `/share.html?fileId=${encodeURIComponent(f.id)}`;
        resultCard.classList.remove('d-none');

        CV.toast(`"${f.originalFilename}" encrypted and stored safely!`, 'success');
        fileInput.value = '';
        chosenFile = null;
        selectedBox.classList.add('d-none');
      } else {
        errorBox.textContent = data.error || `Upload failed (${xhr.status})`;
        errorBox.classList.remove('d-none');
        progressCard.classList.add('d-none');
        CV.toast(errorBox.textContent, 'error');
      }

      uploadBtn.disabled = !chosenFile;
      uploadBtn.innerHTML = '<i class="bi bi-lock-fill me-1"></i>Encrypt &amp; Upload File';
    });

    xhr.addEventListener('error', () => {
      errorBox.textContent = 'Network error during upload. Please verify the server is running.';
      errorBox.classList.remove('d-none');
      progressCard.classList.add('d-none');
      uploadBtn.disabled = false;
      uploadBtn.innerHTML = '<i class="bi bi-lock-fill me-1"></i>Encrypt &amp; Upload File';
    });

    xhr.send(formData);
  });
});
