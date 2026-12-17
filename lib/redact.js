/**
 * Replace exact secret values in text that may be returned to the model.
 * This is a safety net for ordinary output, not a boundary against encoding.
 */
export function redactText(text, secrets) {
  let output = String(text ?? '');
  const ordered = [...secrets]
    .filter(secret => typeof secret.value === 'string' && secret.value.length > 0)
    .sort((left, right) => right.value.length - left.value.length);
  for (const secret of ordered) {
    output = output.split(secret.value).join(`[secret:${secret.name}]`);
  }
  return output;
}

export function secretView(name, buffer) {
  return { name, value: buffer.toString('utf8') };
}
