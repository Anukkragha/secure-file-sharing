'use strict';

const multer = require('multer');
const config = require('../config/env');
const { isValidFileExtension } = require('./security');

// Store uploaded bytes strictly in memory so plaintext files are NEVER written to disk.
// They are encrypted immediately with AES-256-GCM before persisting ciphertext (.enc).
const storage = multer.memoryStorage();

const upload = multer({
  storage,
  limits: {
    fileSize: config.MAX_FILE_SIZE_BYTES,
    files: 1
  },
  fileFilter: (req, file, cb) => {
    if (!isValidFileExtension(file.originalname)) {
      const err = new Error('UNSUPPORTED_FILE_TYPE');
      err.code = 'UNSUPPORTED_FILE_TYPE';
      return cb(err, false);
    }
    cb(null, true);
  }
});

function handleSingleUpload(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (!err) return next();

    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({
        error: `File exceeds the maximum allowed size of ${config.MAX_FILE_SIZE_MB} MB.`
      });
    }
    if (err.code === 'UNSUPPORTED_FILE_TYPE') {
      return res.status(400).json({
        error: 'Unsupported or blocked file type. Please upload an allowed document, image, archive, media, or source file.'
      });
    }
    if (err.code === 'LIMIT_FILE_COUNT') {
      return res.status(400).json({ error: 'Only one file can be uploaded at a time.' });
    }
    return res.status(400).json({ error: 'Invalid file upload request.' });
  });
}

module.exports = {
  handleSingleUpload
};
