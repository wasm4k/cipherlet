// Convert only module boundaries; keep the handwritten ES5 function bodies intact.
import assert from 'node:assert/strict';

function dependency(node) {
  if (node?.type !== 'CallExpression' || node.callee.name !== 'require') return null;
  assert(node.arguments.length === 1 && /^\.\/[a-z0-9-]+\.js$/.test(node.arguments[0].value),
    'Runtime dependencies must be literal local module paths');
  return node.arguments[0].value;
}

function member(node, object, property) {
  return node?.type === 'MemberExpression' && !node.computed &&
    node.object.name === object && (property === undefined || node.property.name === property);
}

export function esmSource(source, acorn, defaultModules) {
  const program = acorn.parse(source, { ecmaVersion: 5 });
  const edits = [], imports = new Map(), extraImports = [];
  const path = file => file.replace(/\.js$/, '.mjs');
  const specifier = (file, name) => defaultModules.has(file) ? name : '* as ' + name;

  function replace(start, end, text) { edits.push({ start, end, text }); }
  function visit(node) {
    if (!node || typeof node !== 'object') return;
    const file = dependency(node);
    if (file) {
      if (!imports.has(file)) {
        const name = file.slice(2, -3).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase()) + 'Dependency';
        assert(!new RegExp('\\b' + name + '\\b').test(source), 'Generated import name collision');
        imports.set(file, name);
        extraImports.push('import ' + specifier(file, name) + " from '" + path(file) + "';");
      }
      replace(node.start, node.end, imports.get(file));
      return;
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) value.forEach(visit);
      else if (value && typeof value === 'object') visit(value);
    }
  }

  // Keep existing dependency names where a top-level binding already exists.
  const importStatements = new Set();
  for (const statement of program.body) {
    if (statement.type !== 'VariableDeclaration' || statement.declarations.length !== 1) continue;
    const declaration = statement.declarations[0], file = dependency(declaration.init);
    if (!file) continue;
    assert(declaration.id.type === 'Identifier' && !imports.has(file));
    imports.set(file, declaration.id.name);
    importStatements.add(statement);
    replace(statement.start, statement.end,
      'import ' + specifier(file, declaration.id.name) + " from '" + path(file) + "';");
  }

  for (const statement of program.body) {
    if (importStatements.has(statement)) continue;
    const assignment = statement.type === 'ExpressionStatement' && statement.expression;
    if (assignment?.type === 'AssignmentExpression' &&
        (member(assignment.left, 'module', 'exports') || member(assignment.left, 'exports'))) {
      assert(assignment.operator === '=');
      const name = member(assignment.left, 'module', 'exports') ? 'default' : assignment.left.property.name;
      const value = assignment.right;
      const file = dependency(value) || (value.type === 'MemberExpression' && dependency(value.object));
      if (file) {
        const original = dependency(value) ? 'default' : value.property.name;
        assert(original !== 'default' || defaultModules.has(file));
        replace(statement.start, statement.end, 'export { ' + original +
          (original === name ? '' : ' as ' + name) + " } from '" + path(file) + "';");
        continue;
      }
      if (value.type === 'Identifier' && value.name === name) {
        replace(statement.start, statement.end, 'export { ' + name + ' };');
        continue;
      }
      replace(statement.start, value.start, name === 'default' ? 'export default ' : 'export var ' + name + ' = ');
      visit(value);
    } else visit(statement);
  }

  let result = source, boundary = source.length;
  for (const edit of edits.sort((a, b) => b.start - a.start)) {
    assert(edit.end <= boundary, 'Overlapping module edits');
    result = result.slice(0, edit.start) + edit.text + result.slice(edit.end);
    boundary = edit.start;
  }
  result = (extraImports.length ? extraImports.join('\n') + '\n\n' : '') + result;
  // A Wasm instance's .exports.memory is an ordinary property access.
  assert(!/\brequire\s*\(|\bmodule\.exports\b|(?:^|[^\w$.])exports\./.test(result), 'Unconverted CommonJS boundary');
  acorn.parse(result, { ecmaVersion: 2015, sourceType: 'module' });
  return result;
}
