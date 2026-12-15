// Fills in the contact email, owner name and booking link from config.js.
(function(){
  const S = window.SITE || {};
  window.emailBrian = function(subject, body){
    location.href = "mailto:"+S.email+"?subject="+encodeURIComponent(subject)+"&body="+encodeURIComponent(body||"");
  };
  function wire(){
    document.querySelectorAll("[data-site-email]").forEach(a=>{a.textContent=S.email;a.href="mailto:"+S.email+(a.dataset.subject?"?subject="+encodeURIComponent(a.dataset.subject):"");});
    document.querySelectorAll("[data-site-owner]").forEach(e=>e.textContent=S.owner);
    document.querySelectorAll("[data-booking]").forEach(a=>{
      if (S.bookingUrl) { a.href=S.bookingUrl; a.target="_blank"; a.rel="noopener"; }
      else { a.href="mailto:"+S.email+"?subject="+encodeURIComponent("Fit call for the Cyber Risk Checkup"); }
    });
    document.querySelectorAll("[data-booking-note]").forEach(p=>p.hidden=!!S.bookingUrl);
  }
  if (document.readyState==="loading") document.addEventListener("DOMContentLoaded", wire); else wire();
})();
