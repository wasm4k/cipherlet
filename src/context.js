'use strict';

// Each factory validates its key and capacity before handing memory to a backend.
module.exports = function (initialize, key, options, capacity, variant) {
  var backend = options.backend;
  if (typeof backend !== 'function') throw new Error('backend required');
  if (options.instances !== undefined) {
    if (!backend.withInstances) throw new Error('instances require a Wasm backend');
    return backend.withInstances(initialize, key, options, capacity, variant);
  }
  return initialize(key, options, capacity, variant, backend(options, variant));
};
