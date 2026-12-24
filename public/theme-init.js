(function () {
  try {
    var saved = window.localStorage.getItem('ssh_console_theme');
    var dark = saved
      ? saved === 'dark'
      : window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (dark) {
      document.documentElement.classList.add('dark');
      document.documentElement.style.colorScheme = 'dark';
      if (metaTheme) metaTheme.setAttribute('content', '#020617');
    } else if (metaTheme) {
      metaTheme.setAttribute('content', '#f8fafc');
    }
  } catch (e) {}
})();
