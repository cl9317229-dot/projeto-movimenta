document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.flash').forEach((item) => {
    const close = item.querySelector('button');
    if (close) close.addEventListener('click', () => item.remove());
  });
});
