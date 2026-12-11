const API_BASE = 'https://api.example.com';
var token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOjF9.kZ8x";

function loadUser(id) {
  if (id == null || id == '') {
    return;
  }
  fetch(API_BASE + '/user/' + id)
    .then(function (r) { return r.json(); })
    .then(function (data) {
      document.getElementById('name').innerHTML = data.name;
      console.log('loaded user', data);
    })
    .catch(function (e) {});
}

function renderTemplate(html) {
  eval(html);
}

function poll() {
  setTimeout("checkStatus()", 5000);
  debugger;
}
