'use strict';

var instances = require('./wasm-instances.js');

/** @internal Expose one complete-message operation. Project before attaching
 * shared-instance ownership so unselected methods never acquire wrappers. */
module.exports = function (factory, backend, key, options, gcm, method, direction) {
  function select(context) {
    var session = {
      backend: context.backend, capacity: context.capacity, simd: context.simd,
      destroy: context.destroy
    };
    session[direction] = context[method];
    return session;
  }
  var ownsInstances = options.instances !== undefined;
  if (ownsInstances) {
    backend.withInstances = function (initialize, key, options, capacity, variant) {
      function initializeSession(key, options, capacity, variant, core) {
        return select(initialize(key, options, capacity, variant, core));
      }
      return instances.withInstances.call(backend, initializeSession, key, options, capacity, variant);
    };
  }
  var context = factory(key, { backend: backend, modules: options.modules, instances: options.instances,
    capacity: options.capacity, gcm: gcm });
  return ownsInstances ? context : select(context);
};
