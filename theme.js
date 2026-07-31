(function(){
  var btn = document.getElementById('theme-toggle');
  if(!btn) return;

  function applyTheme(theme){
    document.documentElement.setAttribute('data-theme', theme);
    try{ localStorage.setItem('glasshouse-theme', theme); }catch(e){}
  }

  btn.addEventListener('click', function(){
    var current = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    applyTheme(current === 'light' ? 'dark' : 'light');
  });
})();
