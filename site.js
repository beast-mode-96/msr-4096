// MSR 4096 — accessible project category filters and text search.
(function(){
  var grid=document.getElementById("project-grid");
  if(!grid)return;
  var buttons=Array.from(document.querySelectorAll(".filter[data-filter]"));
  var count=document.getElementById("project-count");
  var cards=Array.from(grid.querySelectorAll(".card[data-cat]"));
  var input=document.getElementById("project-search");
  var clear=document.getElementById("project-clear");
  var empty=document.getElementById("project-empty");
  var category="all";
  function apply(){
    var query=input?input.value.trim().toLocaleLowerCase():"";
    var shown=0;
    buttons.forEach(function(b){var selected=b.dataset.filter===category;b.classList.toggle("is-on",selected);b.setAttribute("aria-pressed",String(selected));});
    cards.forEach(function(card){
      var haystack=(card.textContent+" "+card.dataset.cat+" "+card.dataset.status).toLocaleLowerCase();
      var show=(category==="all"||card.dataset.cat===category)&&query.split(/\s+/).every(function(term){return haystack.includes(term);});
      card.hidden=!show;if(show)shown++;
    });
    if(count)count.textContent="Showing "+shown+" of "+cards.length;
    if(empty)empty.hidden=shown!==0;
    if(clear)clear.hidden=!query;
  }
  buttons.forEach(function(b){b.addEventListener("click",function(){category=b.dataset.filter;apply();});});
  if(input)input.addEventListener("input",apply);
  if(clear)clear.addEventListener("click",function(){input.value="";apply();input.focus();});
  apply();
})();
