'use strict';

exports.createAES = require('./aes.js').createAES;
exports.createAESXTS = require('./aes-xts.js').createAESXTS;
exports.createChaCha20 = require('./chacha20.js').createChaCha20;
exports.createXChaCha20 = require('./xchacha20.js').createXChaCha20;
exports.createSalsa20 = require('./salsa20.js').createSalsa20;
exports.createXSalsa20 = require('./xsalsa20.js').createXSalsa20;
exports.prepareModules = require('./prepare.js').prepareModules;
